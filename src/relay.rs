//! Per-job pass relay. Credentials enter the daemon through a pipe, never its
//! arguments or environment. The socket protocol is shared with `pass`.

use crate::http::{self, Body};
use crate::metrics::send::{self, Credentials};
use crate::pass::{self, Envelope, PathsetRef, Request, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::File;
#[cfg(test)]
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
#[cfg(test)]
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const CALL_TIMEOUT: Duration = Duration::from_secs(5);
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_FLUSH_MS: u64 = 120_000;
const QUEUE_LIMIT: usize = 256;
const USE_QUEUE_LIMIT: usize = QUEUE_LIMIT - 64;
const MAX_CLIENTS: usize = 64;
const MAX_BLOB_CACHE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_BLOB_CACHE_FILES: usize = 128;
const PARTIAL_IDLE: Duration = Duration::from_secs(60);
const MAX_STAGED_PUBLICATIONS: usize = 16;
const MAX_DEPENDENCY_SLOTS: usize = pass::MAX_PUBLISH_HASHES_PER_PAGE * pass::MAX_PUBLISH_PAGES * 2;
const MAX_TRACKED_BLOBS: usize = MAX_DEPENDENCY_SLOTS;
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// The socket of a relay a step starts with `relay start`.
const EXPLICIT_SOCKET: &str = "relay.sock";
const EXPLICIT_SOCKET_C: &std::ffi::CStr = c"relay.sock";

#[derive(Serialize, Deserialize)]
struct Startup {
    service_url: String,
    curl: PathBuf,
    /// The audience of a token GitHub mints for this service.
    audience: String,
    auth: Option<AuthSpec>,
    secret_key: Option<String>,
    /// The hosted service admits the job before the relay serves it.
    session: Option<Session>,
    /// Exit after this long with no `stoop` holding the job's lease.
    idle_ms: Option<u64>,
    /// The socket's name in the job state directory.
    socket: String,
}

/// Where the job's token comes from.
#[derive(Serialize, Deserialize)]
enum AuthSpec {
    Github {
        url: String,
        token: String,
    },
    Fixed(String),
    Cli(crate::hosted::CliMint),
    /// A Stoop token, traded for a job token as the relay needs one.
    Stoop {
        url: String,
        credential: crate::login::Credential,
        run: String,
    },
}

#[derive(Serialize, Deserialize)]
struct Session {
    /// The repository a Buildkite job says it built; its token does not.
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<String>,
}

/// The service a relay serves.
#[derive(Clone, Copy)]
pub(crate) enum Target<'a> {
    Hosted,
    /// A customer-run service, in plaintext.
    Customer(&'a str),
    /// A debug loopback stand-in for the sealed service.
    Sealed(&'a str),
}

#[derive(Debug)]
pub(crate) enum StartError {
    /// This job is not set up to share.
    Setup(String),
    /// The service refused the job, or the relay could not reach it.
    Service(String),
}

impl From<&str> for StartError {
    fn from(reason: &str) -> Self {
        Self::Setup(reason.into())
    }
}

impl From<String> for StartError {
    fn from(reason: String) -> Self {
        Self::Setup(reason)
    }
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Setup(reason) | Self::Service(reason) => f.write_str(reason),
        }
    }
}

pub(crate) fn command(args: &[OsString]) -> i32 {
    let result = match args.first().and_then(|v| v.to_str()) {
        Some("start") if args.len() == 1 => command_start(Target::Hosted),
        // Released callers, the Action among them, name the hosted default this way.
        Some("start") if args.len() == 2 && args[1] == "--managed" => command_start(Target::Hosted),
        Some("start") if args.len() == 3 && args[1] == "--url" => match args[2].to_str() {
            Some(url) => command_start(Target::Customer(url)),
            None => Err("invalid service origin".into()),
        },
        Some("start") if args.len() == 4 && args[1] == "--url" && args[3] == "--sealed" => {
            match args[2].to_str() {
                Some(url) if cfg!(debug_assertions) && http::is_loopback_http(url) => {
                    command_start(Target::Sealed(url))
                }
                _ => Err("sealed URL override requires a debug loopback origin".into()),
            }
        }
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
            eprintln!("usage: stoop relay start [--url ORIGIN [--sealed]] | flush [--deadline-ms N] | stop");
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

fn publish_job_receipt(deadline: Instant) {
    match crate::ledger::job_receipt() {
        Ok(Some(receipt)) => {
            let expected = socket_path().ok();
            let configured = std::env::var_os("STOOP_PASS").map(PathBuf::from);
            let result = if expected.is_some() && expected == configured {
                pass::Client::configured()
                    .ok_or(())
                    .and_then(|client| client.send_receipt(receipt, deadline).map_err(|_| ()))
            } else {
                Err(())
            };
            match result {
                Ok(()) => eprintln!("stoop: job receipt shared"),
                Err(()) => eprintln!("stoop: job receipt was not shared"),
            }
        }
        Ok(None) => {}
        Err(reason) => eprintln!("stoop: job receipt was not shared: {reason}"),
    }
}

fn socket_path() -> Result<PathBuf, String> {
    let root = crate::hosted::job_temp().ok_or("RUNNER_TEMP or STOOP_JOB_TEMP is not set")?;
    Ok(root.join("stoop").join(EXPLICIT_SOCKET))
}

fn command_start(target: Target<'_>) -> Result<(), String> {
    if !matches!(target, Target::Hosted) {
        return start(target, None).map_err(|error| error.to_string());
    }
    let refused =
        crate::hosted::provider().and_then(|provider| crate::hosted::untrusted(provider, false));
    let started = match refused {
        Some(reason) => Err(reason.into()),
        None => start(target, None).map_err(|error| error.to_string()),
    };
    match started {
        // A job with no key never fails for it: it records locally.
        Err(reason) if !crate::hosted::has_key() => {
            eprintln!("stoop: shared passes off: {reason}; passes stay local");
            crate::hosted::mark_keyless();
            Ok(())
        }
        started => started,
    }
}

/// The hosted pass service this build talks to. Only release builds have one; a debug build
/// may name a loopback stand-in.
pub(crate) fn hosted_origin() -> Option<String> {
    if cfg!(debug_assertions) {
        if let Some(url) = crate::run::env_str("STOOP_TEST_HOSTED_ORIGIN") {
            return http::is_loopback_http(&url).then_some(url);
        }
    }
    option_env!("STOOP_MANAGED_PASSES_ORIGIN")
        .filter(|origin| managed_origin(origin))
        .map(str::to_owned)
}

const HOSTED_REFUSAL: &str = "plaintext relay refused for a Stoop origin; use stoop relay start";

/// A service origin the relay may talk to: a valid origin that is not one stoop serves.
fn checked_origin(url: &str) -> Result<&str, String> {
    let origin = http::service_origin(url).ok_or("invalid service origin")?;
    if http::stoop_hosted(origin) || operated_host(origin) {
        return Err(HOSTED_REFUSAL.into());
    }
    Ok(origin)
}

fn managed_origin(url: &str) -> bool {
    let Some(number) = url
        .strip_prefix("https://stoop-passes-")
        .and_then(|rest| rest.strip_suffix(".us-central1.run.app"))
    else {
        return false;
    };
    !number.is_empty() && !number.starts_with('0') && number.bytes().all(|b| b.is_ascii_digit())
}

fn operated_host(url: &str) -> bool {
    let Some((_, authority)) = url.split_once("://") else {
        return false;
    };
    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    // Identify the already operated host without embedding its project number.
    const OPERATED_HOST_SHA256: [u8; 32] = [
        0x52, 0x92, 0x94, 0x52, 0xd3, 0x56, 0xf7, 0x16, 0x8b, 0x0c, 0x56, 0x6e, 0x88, 0xde, 0x2b,
        0xfe, 0xc6, 0x4b, 0x7a, 0x96, 0x1e, 0xb5, 0x5c, 0x2a, 0xe3, 0x17, 0x77, 0xf5, 0xbc, 0xf5,
        0xe7, 0x37,
    ];
    ring::digest::digest(&ring::digest::SHA256, host.as_bytes()).as_ref()
        == &OPERATED_HOST_SHA256[..]
        || option_env!("STOOP_MANAGED_PASSES_ORIGIN")
            .and_then(|origin| origin.strip_prefix("https://"))
            .is_some_and(|expected| host == expected)
}

fn checked_sealed_origin(url: &str) -> Result<&str, String> {
    let origin = http::service_origin(url).ok_or("invalid service origin")?;
    let configured =
        option_env!("STOOP_MANAGED_PASSES_ORIGIN").filter(|value| managed_origin(value));
    if configured == Some(origin) || (cfg!(debug_assertions) && http::is_loopback_http(origin)) {
        Ok(origin)
    } else {
        Err("invalid sealed service origin".into())
    }
}

fn pass_key() -> Result<String, StartError> {
    let key = crate::run::secret_key_value()
        .and_then(|value| value.into_string().ok())
        .filter(|value| !value.is_empty())
        .ok_or("set STOOP_SECRET_KEY to share passes through the hosted service")?;
    crate::seal::Key::parse(&key).map_err(|_| "invalid STOOP_SECRET_KEY")?;
    Ok(key)
}

fn github_auth() -> Option<AuthSpec> {
    Some(AuthSpec::Github {
        url: crate::run::id_token_string("ACTIONS_ID_TOKEN_REQUEST_URL")?,
        token: crate::run::id_token_string("ACTIONS_ID_TOKEN_REQUEST_TOKEN")?,
    })
}

/// `STOOP_PASS_TOKEN`, which the job minted itself.
fn fixed_auth() -> Option<AuthSpec> {
    crate::run::pass_token_value()
        .and_then(|value| value.into_string().ok())
        .filter(|value| crate::hosted::valid_token(value))
        .map(AuthSpec::Fixed)
}

/// The job token the CI system gives this job, and the source Buildkite must name.
fn provider_auth() -> Result<(AuthSpec, Option<String>), StartError> {
    use crate::hosted::{Provider, PASS_AUDIENCE};
    let provider = crate::hosted::provider().ok_or("this is not a supported CI job")?;
    let auth = match provider {
        Provider::GitHub => github_auth().ok_or("grant the job `id-token: write` permission")?,
        Provider::GitLab => fixed_auth().ok_or(
            "STOOP_PASS_TOKEN is not set; extend .stoop from https://stoop.build/ci/gitlab-v1.yml",
        )?,
        Provider::CircleCi | Provider::Buildkite => AuthSpec::Cli(
            crate::hosted::cli_mint(provider, PASS_AUDIENCE)
                .ok_or("this provider has no token command")??,
        ),
        Provider::Bitbucket => AuthSpec::Fixed(crate::hosted::job_token(PASS_AUDIENCE)?),
    };
    let source = (provider == Provider::Buildkite)
        .then(|| crate::run::env_str("BUILDKITE_REPO"))
        .flatten()
        .map(|remote| crate::hosted::repository_path(&remote));
    Ok((auth, source))
}

fn hosted_startup() -> Result<Startup, StartError> {
    use crate::hosted::PASS_AUDIENCE;
    // A public project needs no key: the service holds one and the session returns it.
    let secret_key = crate::hosted::has_key().then(pass_key).transpose()?;
    let origin = hosted_origin().ok_or("this build of stoop has no hosted pass service")?;
    // A Stoop token is the user's own choice, so it wins over the CI system's.
    let (auth, source) = match crate::login::credential() {
        Some(credential) => {
            let credential = credential.as_ref().map_err(|reason| *reason)?.clone();
            let url =
                crate::login::exchange_url().ok_or("this build of stoop has no sign-in service")?;
            let run = crate::login::run_id()?;
            (
                AuthSpec::Stoop {
                    url,
                    credential,
                    run,
                },
                None,
            )
        }
        None => provider_auth()?,
    };
    Ok(Startup {
        service_url: origin,
        curl: resolve_curl()?,
        audience: PASS_AUDIENCE.into(),
        auth: Some(auth),
        secret_key,
        session: Some(Session { source }),
        idle_ms: None,
        socket: EXPLICIT_SOCKET.into(),
    })
}

/// A plaintext service, or the debug stand-in for the sealed one.
fn url_startup(url: &str, sealed: bool) -> Result<Startup, StartError> {
    let origin = if sealed {
        checked_sealed_origin(url)?
    } else {
        checked_origin(url.trim_end_matches('/'))?
    };
    let secret_key = sealed.then(pass_key).transpose()?;
    let minted = || {
        use crate::hosted::Provider;
        let provider = crate::hosted::provider()
            .filter(|provider| matches!(provider, Provider::CircleCi | Provider::Buildkite))?;
        crate::hosted::cli_mint(provider, origin)?
            .ok()
            .map(AuthSpec::Cli)
    };
    // A token made for the hosted service or its reports never goes anywhere else.
    let mut fixed = fixed_auth();
    let hosted_token = !sealed
        && matches!(&fixed, Some(AuthSpec::Fixed(token)) if crate::hosted::for_stoop(token));
    if hosted_token {
        fixed = None;
    }
    let auth = github_auth().or(fixed).or_else(minted);
    if hosted_token && auth.is_none() {
        return Err(StartError::Setup(
            "STOOP_PASS_TOKEN is for the hosted service; mint one for your pass service".into(),
        ));
    }
    Ok(Startup {
        service_url: origin.to_owned(),
        curl: resolve_curl()?,
        audience: origin.to_owned(),
        auth,
        secret_key,
        session: None,
        idle_ms: None,
        socket: EXPLICIT_SOCKET.into(),
    })
}

/// Start the job's relay as a daemon. `idle` is set for a relay stoop started by itself.
pub(crate) fn start(target: Target<'_>, idle: Option<Duration>) -> Result<(), StartError> {
    let mut startup = match target {
        Target::Hosted => hosted_startup()?,
        Target::Customer(url) => url_startup(url, false)?,
        Target::Sealed(url) => url_startup(url, true)?,
    };
    startup.idle_ms = idle.map(|idle| u64::try_from(idle.as_millis()).unwrap_or(u64::MAX));
    // Only a relay stoop starts by itself idles out.
    if idle.is_some() {
        startup.socket = crate::hosted::automatic_socket(match target {
            Target::Customer(url) => Some(url),
            _ => None,
        });
    }
    let url = startup.service_url.clone();
    let wait = ready_timeout(&startup);
    let secrets: Vec<&str> = match &startup.auth {
        Some(AuthSpec::Github { url, token }) => vec![url, token],
        Some(AuthSpec::Fixed(token)) => vec![token],
        Some(AuthSpec::Stoop { credential, .. }) => vec![&credential.token],
        Some(AuthSpec::Cli(_)) | None => Vec::new(),
    }
    .into_iter()
    .map(String::as_str)
    .chain(startup.secret_key.as_deref())
    .chain([url.as_str()])
    .collect();
    let executable = std::env::current_exe().map_err(|_| "cannot locate stoop")?;
    let mut command = Command::new(executable);
    // The daemon outlives this step. Holding the checkout as its working
    // directory would prevent the next macOS step from mounting the overlay.
    command
        .current_dir("/")
        .args(["relay", "serve"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // The service address may also have been supplied in a workflow input.
    // Do not leave it, or either OIDC request value, in the daemon environment.
    for (key, value) in std::env::vars_os() {
        let bytes = value.as_os_str().as_bytes();
        if secrets.iter().any(|v| contains(bytes, v.as_bytes()))
            || key == "STOOP_PASS_TOKEN"
            || key == "STOOP_REPORT_TOKEN"
            || key == "STOOP_SECRET_KEY"
            || key == "STOOP_TOKEN"
            || crate::hosted::JOB_CREDENTIALS
                .iter()
                .any(|name| key == *name)
        {
            command.env_remove(key);
        } else if (key == "RUNNER_TEMP" || key == "STOOP_JOB_TEMP")
            && std::path::Path::new(&value).is_relative()
        {
            // Resolve relative job paths before leaving the caller's directory.
            command.env(
                key,
                std::path::absolute(value).map_err(|_| "invalid job temp")?,
            );
        }
    }
    if let Some(directory) = crate::hosted::signed_in() {
        command.env("STOOP_JOB_TEMP", directory);
    }
    // Its own session: a step's cancel signals do not reach it, and it holds no terminal.
    // And not this process's child: the tracer waits for every child, so a relay it had
    // to wait for would outlive the command and hold the run open.
    // SAFETY: setsid, fork and _exit are async-signal-safe; this runs before exec.
    unsafe {
        command.pre_exec(|| {
            libc::setsid();
            match libc::fork() {
                -1 => Err(std::io::Error::last_os_error()),
                0 => Ok(()),
                _ => libc::_exit(0),
            }
        });
    }
    let mut child = command.spawn().map_err(|_| "cannot start relay")?;
    let input = child.stdin.take();
    let output = child.stdout.take();
    // Reap the intermediate process; the relay belongs to init.
    child.wait().map_err(|_| "cannot start relay")?;
    // A relay that does not become ready exits by itself at the same deadline.
    let mut input = input.ok_or("cannot start relay")?;
    pass::write_frame(&mut input, &startup).map_err(|_| "cannot start relay")?;
    drop(input);
    let output = output.ok_or("cannot start relay")?;
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut output = output;
        let _ = tx.send(pass::read_frame::<Response>(&mut output));
    });
    match rx.recv_timeout(wait) {
        Ok(Ok(Response::Ok)) => Ok(()),
        Ok(Ok(Response::Error { message, .. })) if startup.session.is_some() => {
            Err(StartError::Service(message))
        }
        Ok(Ok(Response::Error { message, .. })) => Err(StartError::Setup(message)),
        _ => Err("relay did not start".into()),
    }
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

const NEEDS_KEY: &str = "this project needs a STOOP_SECRET_KEY secret to share passes";

/// A session asks the service before the relay is ready, which a cold start makes slower.
const SESSION_TIMEOUT: Duration = Duration::from_secs(20);

fn ready_timeout(startup: &Startup) -> Duration {
    if startup.session.is_some() {
        SESSION_TIMEOUT
    } else {
        CALL_TIMEOUT
    }
}

/// Wait for what the relay at `socket` has queued, saying nothing on stdout.
pub(crate) fn flush_at(socket: &Path, deadline: Duration) -> Option<pass::FlushSnapshot> {
    let end = Instant::now() + deadline + Duration::from_secs(1);
    let mut stream = pass::connect_until(socket, end).ok()?;
    let request = Request::Flush {
        deadline_ms: u64::try_from(deadline.as_millis()).unwrap_or(MAX_FLUSH_MS),
    };
    pass::write_frame_until(&mut stream, &request, end).ok()?;
    match pass::read_frame_until(&mut stream, end).ok()? {
        Response::Flushed { snapshot } if snapshot.valid() => Some(snapshot),
        _ => None,
    }
}

/// The short directory that holds the socket `name` when the job state directory's path is too
/// long for one.
fn short_socket_directory(state: &crate::journal::JobState, name: &str) -> Option<PathBuf> {
    match pass::socket_location(&state.directory_path().join(name)) {
        std::borrow::Cow::Owned(socket) => socket.parent().map(PathBuf::from),
        std::borrow::Cow::Borrowed(_) => None,
    }
}

/// The directory that holds the socket `name`: the job state directory, or the private short
/// one, made here if need be.
fn socket_directory(state: &crate::journal::JobState, name: &str) -> Result<File, String> {
    let job = state.relay_directory()?;
    let Some(short) = short_socket_directory(state, name) else {
        return Ok(job);
    };
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    match std::fs::DirBuilder::new().mode(0o700).create(&short) {
        Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => {
            return Err(format!(
                "the job directory's path is too long for a socket, and {} cannot be made",
                short.display()
            ));
        }
        _ => {}
    }
    let refused = || format!("{} is not this user's private directory", short.display());
    let directory = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(&short)
        .map_err(|_| refused())?;
    if !pass::private_to_this_user(&short) {
        return Err(refused());
    }
    Ok(directory)
}

fn control(request: Request, timeout: Duration) -> Result<(), String> {
    let state = crate::journal::JobState::open()?;
    let directory = socket_directory(&state, EXPLICIT_SOCKET)?;
    let stat = match socket_stat(&directory, EXPLICIT_SOCKET_C).map_err(|_| "relay unavailable")? {
        Some(stat) => stat,
        // `relay start` declined a job with no key, so there is nothing to flush or stop.
        None if crate::hosted::is_keyless(&state.directory_path()) => return Ok(()),
        None => return Err("relay unavailable".into()),
    };
    if !is_owned_socket(&stat) || stat.st_mode & 0o7777 != 0o600 {
        return Err("relay unavailable".into());
    }
    let now = Instant::now();
    let deadline = now + timeout;
    let receipt_deadline = match &request {
        Request::Flush { deadline_ms }
            if std::env::var("STOOP_FINALIZE_JOB").as_deref() == Ok("1") =>
        {
            Some(now + Duration::from_millis(*deadline_ms))
        }
        _ => None,
    };
    let mut stream =
        pass::connect_until(&socket_path()?, deadline).map_err(|_| "relay unavailable")?;
    pass::write_frame_until(&mut stream, &request, deadline).map_err(|_| "relay unavailable")?;
    let response =
        pass::read_frame_until(&mut stream, deadline).map_err(|_| "relay unavailable")?;
    match (request, response) {
        (Request::Stop, Response::Ok) => {
            wait_socket_removed(&directory, socket_identity(&stat), deadline)
        }
        (Request::Flush { .. }, Response::Flushed { snapshot }) if snapshot.valid() => {
            crate::ledger::append_relay_flush(&snapshot);
            println!(
                "stoop: relay: queued {}, published {}, failed {}, pending {}",
                snapshot.publish_queued,
                snapshot.published,
                snapshot.publish_failed,
                snapshot.pending
            );
            if let Some(reason) = snapshot.failure_reason {
                if snapshot.publish_failed > 0 {
                    eprintln!(
                        "stoop: {} passes not shared; a delivery reported: {}",
                        snapshot.publish_failed,
                        reason.message()
                    );
                } else {
                    eprintln!("stoop: pass delivery failed: {}", reason.message());
                }
            }
            if snapshot.pending > 0 {
                Err("publish queue did not flush before the deadline".into())
            } else if snapshot.failed > 0 {
                Err(format!("{} deliveries failed", snapshot.failed))
            } else {
                if let Some(deadline) = receipt_deadline {
                    publish_job_receipt(deadline);
                }
                Ok(())
            }
        }
        (_, Response::Error { code, .. })
            if !code.is_empty()
                && code.len() <= 40
                && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') =>
        {
            Err(format!("relay operation failed ({code})"))
        }
        _ => Err("invalid relay response".into()),
    }
}

fn wait_socket_removed(
    directory: &File,
    expected: (u64, u64),
    deadline: Instant,
) -> Result<(), String> {
    loop {
        match socket_stat(directory, EXPLICIT_SOCKET_C).map_err(|_| "cannot verify relay stop")? {
            None => return Ok(()),
            Some(stat) if socket_identity(&stat) == expected && is_owned_socket(&stat) => {}
            Some(_) => return Err("relay socket changed during stop".into()),
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("relay did not stop before the deadline".into());
        }
        std::thread::sleep(remaining.min(Duration::from_millis(10)));
    }
}

fn serve_child() -> i32 {
    let startup: Startup = match pass::read_frame(&mut std::io::stdin().lock()) {
        Ok(startup) => startup,
        Err(_) => return 1,
    };
    let ready_timeout_of_child = ready_timeout(&startup);
    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let result = serve(startup, &ready_tx);
        if let Err(error) = result {
            let _ = ready_tx.try_send(Err(error));
        }
    });
    let ready = match ready_rx.recv_timeout(ready_timeout_of_child) {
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
    let sealed = startup
        .secret_key
        .as_deref()
        .map(crate::seal::Key::parse)
        .transpose()
        .map_err(|_| "invalid managed pass key")?;
    // Only the hosted service has a session, and it may supply the key only then.
    let origin = if sealed.is_some() || startup.session.is_some() {
        checked_sealed_origin(&startup.service_url)?
    } else {
        checked_origin(&startup.service_url)?
    }
    .to_owned();
    if !startup.curl.is_absolute()
        || !std::fs::metadata(&startup.curl).is_ok_and(|meta| meta.is_file())
    {
        return Err("curl is unavailable".into());
    }
    let audience = startup.audience;
    let credentials = startup.auth.map(|auth| match auth {
        AuthSpec::Github { url, token } => Auth::Github {
            credentials: Credentials::from_parts(url, token),
            audience,
        },
        AuthSpec::Fixed(token) => Auth::Fixed(token),
        AuthSpec::Cli(mint) => Auth::Cli(mint),
        AuthSpec::Stoop {
            url,
            credential,
            run,
        } => Auth::Stoop {
            url,
            credential,
            run,
        },
    });
    let mut service = Service {
        origin,
        curl: startup.curl,
        credentials,
        sealed,
        token: Mutex::new(None),
    };
    if let Some(session) = &startup.session {
        if let Some(key) = service.open_session(session)? {
            service.sealed = Some(key);
        }
    }
    let service = Arc::new(service);
    let state = crate::journal::JobState::open()?;
    let idle = startup.idle_ms.map(Duration::from_millis);
    let lease_directory = state.directory_path();
    let guard = state.lock()?;
    let short = short_socket_directory(&state, &startup.socket);
    let directory = socket_directory(&state, &startup.socket)?;
    let name = std::ffi::CString::new(startup.socket).map_err(|_| "invalid relay socket name")?;
    let (listener, socket_id) = bind_socket(&directory, &name)?;
    listener
        .set_nonblocking(true)
        .map_err(|_| "cannot start relay socket")?;
    drop(guard);

    let progress = Arc::new(Progress::default());
    let blob_states = Arc::new(Mutex::new(HashMap::new()));
    let instance_id = new_instance_id()?;
    let server = Arc::new(Server {
        queue: delivery_queue(&service, &progress, &blob_states, retry_pause),
        vetoes: delivery_queue(&service, &progress, &blob_states, retry_pause),
        uses: use_queue(&service, &progress),
        service,
        directory,
        instance_id,
        progress,
        pathsets: Mutex::new(HashMap::new()),
        uploads: Mutex::new(HashMap::new()),
        publications: Mutex::new(HashMap::new()),
        dependency_slots: Arc::new(AtomicUsize::new(0)),
        blob_states,
        budget: Arc::new(Mutex::new(Budget::default())),
        blobs: Mutex::new(HashMap::new()),
        stopped: AtomicBool::new(false),
        clients: AtomicUsize::new(0),
    });
    ready.send(Ok(())).map_err(|_| "startup receiver closed")?;
    let mut cleanup_at = Instant::now() + Duration::from_secs(10);
    let mut idle_since = None;
    let mut idle_at = Instant::now();
    // Holding this ends the relay: no `stoop` can lease it until the socket is gone.
    let mut _ending = None;
    while !server.stopped.load(Ordering::Acquire) {
        if Instant::now() >= cleanup_at {
            expire_uploads(&server);
            cleanup_at = Instant::now() + Duration::from_secs(10);
        }
        if let Some(idle) = idle.filter(|_| Instant::now() >= idle_at) {
            idle_at = Instant::now() + (idle / 4).min(Duration::from_secs(1));
            let unleased = (server.clients.load(Ordering::Acquire) == 0)
                .then(|| {
                    crate::hosted::lock_file(
                        &lease_directory,
                        "lease",
                        libc::LOCK_EX | libc::LOCK_NB,
                    )
                })
                .flatten();
            match unleased {
                Some(lock)
                    if idle_since.get_or_insert_with(Instant::now).elapsed() >= idle
                        && stop_if_drained(&server.progress) =>
                {
                    _ending = Some(lock);
                    break;
                }
                Some(_) => {}
                None => idle_since = None,
            }
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                idle_since = None;
                if server.clients.fetch_add(1, Ordering::AcqRel) >= MAX_CLIENTS {
                    server.clients.fetch_sub(1, Ordering::AcqRel);
                    if peer(&stream).is_some() {
                        let response = failure("unavailable", "relay client limit exceeded (64)");
                        let _ = pass::write_frame_until(
                            &mut stream,
                            &response,
                            Instant::now() + Duration::from_millis(100),
                        );
                    }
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
            Err(error)
                if error.kind() == std::io::ErrorKind::Interrupted
                    || error.kind() == std::io::ErrorKind::ConnectionAborted => {}
            Err(error) if matches!(error.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) => {
                if let Ok(mut blobs) = server.blobs.lock() {
                    blobs.retain(|_, blob| Arc::strong_count(blob) > 1);
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => {
                drain_after_listener_failure(&server.progress);
                break;
            }
        }
    }
    if let Ok(_guard) = state.lock() {
        if socket_stat(&server.directory, &name)
            .ok()
            .flatten()
            .is_some_and(|stat| socket_identity(&stat) == socket_id && is_owned_socket(&stat))
        {
            // SAFETY: the directory descriptor and NUL-terminated name are valid.
            unsafe { libc::unlinkat(server.directory.as_raw_fd(), name.as_ptr(), 0) };
        }
        // Another target's socket may still be in it, which keeps it.
        if let Some(short) = short {
            let _ = std::fs::remove_dir(short);
        }
    }
    Ok(())
}

fn bind_socket(
    directory: &File,
    name: &std::ffi::CStr,
) -> Result<(UnixListener, (u64, u64)), String> {
    let path = std::path::Path::new(std::ffi::OsStr::from_bytes(name.to_bytes()));
    let original = File::open(".").map_err(|_| "cannot preserve relay working directory")?;
    // Startup occurs before the listener or worker threads exist in this daemon.
    // SAFETY: both descriptors refer to open directories.
    if unsafe { libc::fchdir(directory.as_raw_fd()) } != 0 {
        return Err("cannot enter job state directory".into());
    }
    let result = (|| {
        remove_stale_socket(directory, name)?;
        // This fresh daemon has not started workers; no other thread creates files here.
        // SAFETY: umask changes only this process's file creation mask.
        let previous = unsafe { libc::umask(0o177) };
        let listener = UnixListener::bind(path);
        unsafe { libc::umask(previous) };
        let listener = listener.map_err(|_| "cannot bind relay socket")?;
        let stat = socket_stat(directory, name)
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

fn socket_stat(directory: &File, name: &std::ffi::CStr) -> std::io::Result<Option<libc::stat>> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: the directory descriptor, name and output storage are valid.
    if unsafe {
        libc::fstatat(
            directory.as_raw_fd(),
            name.as_ptr(),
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

fn remove_stale_socket(directory: &File, name: &std::ffi::CStr) -> Result<(), String> {
    let Some(stat) = socket_stat(directory, name).map_err(|_| "cannot inspect relay socket")?
    else {
        return Ok(());
    };
    if !is_owned_socket(&stat) {
        return Err("relay socket path is occupied".into());
    }
    match UnixStream::connect(std::ffi::OsStr::from_bytes(name.to_bytes())) {
        Ok(_) => Err("relay is already running".into()),
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
            // SAFETY: the directory descriptor and NUL-terminated name are valid.
            if unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) } == 0 {
                Ok(())
            } else {
                Err("cannot remove stale relay socket".into())
            }
        }
        Err(_) => Err("cannot check existing relay socket".into()),
    }
}

fn peer(stream: &UnixStream) -> Option<i32> {
    let credentials = pass::peer_credentials(stream).ok()?;
    credentials.same_uid.then_some(credentials.pid.unwrap_or(0))
}

enum Auth {
    Github {
        credentials: Credentials,
        audience: String,
    },
    Fixed(String),
    Cli(crate::hosted::CliMint),
    /// A Stoop token, traded for a job token as the relay needs one.
    Stoop {
        url: String,
        credential: crate::login::Credential,
        run: String,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Refusal {
    None,
    Admission,
    Tenant,
    Empty,
    Other,
}

impl Refusal {
    fn classify(status: u16, body: &[u8]) -> Self {
        // Parse the original bytes, not a Value: duplicate fields must not turn
        // an ambiguous refusal into permission to replay a write.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Marker<'a> {
            refusal: &'a str,
        }
        if (200..300).contains(&status) {
            return Self::None;
        }
        if body.is_empty() {
            return Self::Empty;
        }
        // Serde structs also accept positional arrays. Only objects are markers.
        if !matches!(status, 404 | 429) || !body.trim_ascii_start().starts_with(b"{") {
            return Self::Other;
        }
        match (status, serde_json::from_slice::<Marker<'_>>(body)) {
            (
                429,
                Ok(Marker {
                    refusal: "admission",
                }),
            ) => Self::Admission,
            (404, Ok(Marker { refusal: "tenant" })) => Self::Tenant,
            _ => Self::Other,
        }
    }
}

struct Service {
    origin: String,
    curl: PathBuf,
    credentials: Option<Auth>,
    sealed: Option<crate::seal::Key>,
    token: Mutex<Option<(String, Instant)>>,
}

impl Service {
    /// Ask the hosted service whether this job may share, before serving it. A job with no
    /// key of its own gets the one the service holds for its project, which stays in this
    /// process's memory.
    fn open_session(&self, session: &Session) -> Result<Option<crate::seal::Key>, String> {
        // Leave room for the ready frame to reach the parent.
        let deadline = Instant::now() + SESSION_TIMEOUT - CALL_TIMEOUT;
        // A refused Stoop token says why; its user can act on that.
        let signed = matches!(self.credentials, Some(Auth::Stoop { .. }));
        self.bearer(deadline, false).map_err(|reason| {
            if signed {
                reason
            } else {
                "cannot get a job identity token"
            }
        })?;
        let mut body = json!({
            "custody": if self.sealed.is_some() { "customer" } else { "none" },
        });
        if let Some(source) = &session.source {
            body["source"] = json!(source);
        }
        let body = body.to_string();
        let (status, response, refusal) = self
            .request("POST", "/v1/session", &body, deadline)
            .map_err(|reason| match reason {
                "unauthenticated" => "the hosted service rejected the job token",
                _ => "the hosted service is unreachable",
            })?;
        let answer: Value = serde_json::from_slice(&response).unwrap_or_default();
        let field = |name| answer.get(name).and_then(Value::as_str);
        match (status, refusal, field("refusal")) {
            (200, _, _) if field("tenant").is_some_and(|tenant| !tenant.is_empty()) => {
                if self.sealed.is_some() {
                    return Ok(None);
                }
                // Nothing leaves this job unsealed.
                field("key")
                    .and_then(|key| crate::seal::Key::parse(key).ok())
                    .map(Some)
                    .ok_or_else(|| NEEDS_KEY.into())
            }
            (403, _, Some("custody")) => Err(NEEDS_KEY.into()),
            (404, Refusal::Tenant, _) => {
                Err("this project is not admitted to the hosted service".into())
            }
            (403, _, Some("untrusted")) => Err("the hosted service does not trust this job".into()),
            (403, _, Some("source")) => {
                Err("this project is registered to another source repository".into())
            }
            (401, _, _) => Err("the hosted service rejected the job token".into()),
            _ => Err(format!("the hosted service answered {status}")),
        }
    }

    fn bearer(&self, deadline: Instant, refresh: bool) -> Result<String, &'static str> {
        let credentials = self.credentials.as_ref().ok_or("unauthenticated")?;
        if let Auth::Fixed(value) = credentials {
            return if refresh {
                Err("unauthenticated")
            } else {
                Ok(value.clone())
            };
        }
        if !refresh {
            let token = self.token.lock().map_err(|_| "unavailable")?;
            if let Some((value, until)) = token.as_ref() {
                if *until > Instant::now() {
                    return Ok(value.clone());
                }
            }
        }
        // A slow refresh for another request must not block a veto or run
        // out a shorter lookup budget. Only the cache access is serialized.
        let value = match credentials {
            Auth::Github {
                credentials,
                audience,
            } => send::token_with_curl(credentials, audience, deadline, &self.curl)
                .map_err(|_| "unavailable")?,
            Auth::Cli(mint) => mint.mint(deadline).map_err(|_| "unavailable")?,
            Auth::Stoop {
                url,
                credential,
                run,
            } => crate::login::exchange(url, credential, run, deadline, &self.curl)?,
            Auth::Fixed(value) => value.clone(),
        };
        *self.token.lock().map_err(|_| "unavailable")? =
            Some((value.clone(), Instant::now() + Duration::from_secs(180)));
        Ok(value)
    }

    fn wire_key(&self, original: &str) -> String {
        self.sealed
            .as_ref()
            .map_or_else(|| original.to_owned(), |key| key.index(original))
    }

    fn wire_body(&self, endpoint: &str, mut document: Value) -> Result<String, &'static str> {
        if self.sealed.is_none() {
            if let Some(object) = document.as_object_mut() {
                object.remove("environment");
            }
        }
        if let Some(key) = &self.sealed {
            if matches!(
                endpoint,
                "/v1/pathsets"
                    | "/v1/passes:candidates"
                    | "/v1/passes:find"
                    | "/v1/passes:use"
                    | "/v1/passes"
                    | "/v1/contradictions"
            ) {
                let object = document.as_object_mut().ok_or("invalid request")?;
                let original = object
                    .get("key")
                    .and_then(Value::as_str)
                    .ok_or("invalid request")?;
                object.insert("key".into(), Value::String(self.wire_key(original)));
                if let Some(environment) = object.get("environment") {
                    let digest = key
                        .environment(environment.as_str().ok_or("invalid request")?)
                        .map_err(|_| "invalid request")?;
                    object.insert("environment".into(), Value::String(digest));
                }
                if endpoint == "/v1/passes" {
                    let proof = object
                        .get("proof_hash")
                        .and_then(Value::as_str)
                        .ok_or("invalid request")?;
                    let sealed_proof = key.address(proof).map_err(|_| "invalid request")?;
                    let pathset = object
                        .get("pathset")
                        .and_then(|v| v.get("blob_hash"))
                        .and_then(Value::as_str)
                        .ok_or("invalid request")?;
                    let sealed_pathset = key.address(pathset).map_err(|_| "invalid request")?;
                    object.remove("repair_logless");
                    object.insert("sealed_proof".into(), Value::String(sealed_proof));
                    object.insert("sealed_pathset".into(), Value::String(sealed_pathset));
                    if let Some(blobs) = object.get_mut("blobs") {
                        for hash in blobs.as_array_mut().ok_or("invalid request")? {
                            let address = key
                                .address(hash.as_str().ok_or("invalid request")?)
                                .map_err(|_| "invalid request")?;
                            *hash = Value::String(address);
                        }
                    }
                }
            }
        }
        serde_json::to_string(&document).map_err(|_| "invalid request")
    }

    fn api(
        &self,
        method: &str,
        endpoint: &str,
        document: Value,
        deadline: Instant,
    ) -> Result<(u16, Value), &'static str> {
        let body = self.wire_body(endpoint, document)?;
        self.api_classified(method, endpoint, &body, deadline)
            .map(|(status, value, _)| (status, value))
    }

    fn request(
        &self,
        method: &str,
        endpoint: &str,
        body: &str,
        deadline: Instant,
    ) -> Result<(u16, Vec<u8>, Refusal), &'static str> {
        let url = format!("{}{endpoint}", self.origin);
        for refresh in [false, true] {
            if Instant::now() >= deadline {
                return Err("unavailable");
            }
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
                    body: Body::Json(body),
                    max_response: pass::MAX_FRAME as u64,
                    deadline,
                },
                &mut response,
            )
            .map_err(|_| "unavailable")?;
            if status == 401 && !refresh {
                continue;
            }
            let refusal = Refusal::classify(status, &response);
            return Ok((status, response, refusal));
        }
        Err("unauthenticated")
    }

    fn api_classified(
        &self,
        method: &str,
        endpoint: &str,
        body: &str,
        deadline: Instant,
    ) -> Result<(u16, Value, Refusal), &'static str> {
        let (status, response, refusal) = self.request(method, endpoint, body, deadline)?;
        let document = if status == 503
            && endpoint == "/v1/passes:find"
            && std::str::from_utf8(&response)
                .is_ok_and(|text| text.trim() == "pass candidate limit exceeded")
        {
            Value::String("pass candidate limit exceeded".into())
        } else if status == 204 || !(200..300).contains(&status) {
            Value::Null
        } else {
            serde_json::from_slice(&response).map_err(|_| "invalid service response")?
        };
        Ok((status, document, refusal))
    }

    fn deliver(
        &self,
        method: &str,
        endpoint: &str,
        document: Value,
        policy: &PublishBackpressure<'_>,
        stage: &mut pass::StageCount,
    ) -> Result<(u16, Value), &'static str> {
        // Seal and serialize once. Only a positively identified pre-admission
        // refusal can cause these same bytes to be sent again.
        let body = self.wire_body(endpoint, document)?;
        let mut deadline = policy.deadline;
        loop {
            match self.api_classified(method, endpoint, &body, deadline) {
                Ok((429, _, Refusal::Admission)) => {
                    let Some(next) = policy.retry(stage) else {
                        return Err(stage.fail("quota"));
                    };
                    deadline = next;
                }
                Ok((status, value, _)) => return Ok((status, value)),
                Err(reason) => return Err(stage.fail(reason)),
            }
        }
    }

    fn publish(
        &self,
        envelope: Envelope,
        required_blobs: Vec<String>,
        policy: &PublishBackpressure<'_>,
        stage: &mut pass::StageCount,
    ) -> Result<(), &'static str> {
        let encode = || serde_json::to_value(&envelope).map_err(|_| "invalid request");
        let mut body = encode()?;
        // Larger publications still use all pages to verify delivery locally.
        // Never send a partial dependency list as if it covered the whole pass.
        let tracked = (1..=pass::MAX_PUBLISH_HASHES_PER_PAGE).contains(&required_blobs.len());
        if tracked {
            body["blobs"] = Value::Array(required_blobs.into_iter().map(Value::String).collect());
        }
        let (mut status, _) = self.deliver("PUT", "/v1/passes", body.clone(), policy, stage)?;
        if status == 400 && envelope.environment.is_some() {
            body.as_object_mut()
                .ok_or("invalid request")?
                .remove("environment");
            status = self.deliver("PUT", "/v1/passes", body, policy, stage)?.0;
        }
        if tracked && status == 400 {
            let mut fallback = encode()?;
            fallback
                .as_object_mut()
                .ok_or("invalid request")?
                .remove("environment");
            status = self
                .deliver("PUT", "/v1/passes", fallback, policy, stage)?
                .0;
        }
        stage.acknowledge(status)
    }

    fn upload(
        &self,
        hash: &str,
        size: u64,
        file: &File,
        policy: &PublishBackpressure<'_>,
        stages: &mut pass::Stages,
    ) -> Result<(), &'static str> {
        // Ask by the keyed address first. Even a large output already present
        // in the store needs no encryption, staging file or second read.
        let (address, wire_size) = if let Some(key) = &self.sealed {
            if size > pass::MAX_BLOB_SIZE - crate::seal::OVERHEAD {
                return Err("too_large");
            }
            (
                key.address(hash).map_err(|_| "invalid blob identity")?,
                size + crate::seal::OVERHEAD,
            )
        } else {
            (hash.to_owned(), size)
        };
        let request = if self.sealed.is_some() {
            json!({"hash": address, "size": wire_size, "sealed": true})
        } else {
            json!({"hash": address, "size": wire_size})
        };
        let stage = &mut stages.missing;
        let (status, answer) = self.deliver("POST", "/v1/blobs:missing", request, policy, stage)?;
        if status == 413 {
            return Err(stage.fail("too_large"));
        }
        if status != 200 {
            return Err(stage.fail(status_reason(status)));
        }
        match answer.get("exists").and_then(Value::as_bool) {
            Some(true) => return Ok(()),
            Some(false) => {}
            None => return Err(stage.fail("unavailable")),
        }
        let url = answer
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| stage.fail("invalid upload response"))?;
        let headers = signed_headers(&answer).map_err(|reason| stage.fail(reason))?;
        if !valid_upload_headers(&headers, wire_size) {
            return Err(stage.fail("refused"));
        }
        if !file
            .metadata()
            .is_ok_and(|metadata| metadata.is_file() && metadata.len() == size)
        {
            return Err("refused");
        }
        let mut sealed_file = None;
        let mut digest = None;
        if let Some(key) = &self.sealed {
            let mut input = file.try_clone().map_err(|_| "cannot read blob")?;
            input
                .seek(SeekFrom::Start(0))
                .map_err(|_| "cannot read blob")?;
            let mut plaintext = Vec::with_capacity(wire_size as usize);
            input
                .take(size + 1)
                .read_to_end(&mut plaintext)
                .map_err(|_| "cannot read blob")?;
            if plaintext.len() as u64 != size {
                return Err("cannot read blob");
            }
            let encrypted = key.seal(hash, plaintext).map_err(|_| "cannot seal blob")?;
            digest = Some(blake3::hash(&encrypted).to_hex().to_string());
            let directory = socket_path().map_err(|_| "cannot store blob")?;
            let directory = File::open(directory.parent().ok_or("cannot store blob")?)
                .map_err(|_| "cannot store blob")?;
            let mut staged = temporary_file(&directory)?;
            staged
                .write_all(&encrypted)
                .map_err(|_| "cannot store blob")?;
            sealed_file = Some(staged);
        }
        let file = sealed_file.as_ref().unwrap_or(file);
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
                deadline: policy.deadline,
            },
            &mut std::io::sink(),
        )
        .map_err(|_| stages.upload.fail("unavailable"))?;
        if status == 412 && self.sealed.is_some() {
            return self.confirm_promoted_blob(&address, policy, &mut stages.upload);
        }
        if !(200..300).contains(&status) && status != 412 {
            return Err(stages.upload.fail(status_reason(status)));
        }
        let finalize = match digest {
            Some(digest) => json!({"hash": address, "sealed": true, "digest": digest}),
            None => json!({"hash": address}),
        };
        let (status, _) = self.deliver(
            "POST",
            "/v1/blobs:finalize",
            finalize,
            policy,
            &mut stages.finalize,
        )?;
        stages.finalize.acknowledge(status)
    }

    // A competing uploader may have claimed the same staging reservation.
    // Only the verified-object lookup can confirm it was promoted.
    fn confirm_promoted_blob(
        &self,
        address: &str,
        policy: &PublishBackpressure<'_>,
        stage: &mut pass::StageCount,
    ) -> Result<(), &'static str> {
        if Instant::now() >= policy.deadline {
            return Err("unavailable");
        }
        loop {
            match self.deliver(
                "POST",
                "/v1/blobs:get",
                json!({"hash": address, "sealed": true}),
                policy,
                stage,
            )? {
                (200, answer)
                    if answer
                        .get("url")
                        .and_then(Value::as_str)
                        .is_some_and(|url| !url.is_empty())
                        && signed_headers(&answer).is_ok() =>
                {
                    return Ok(())
                }
                (404, _) => {
                    let remaining = policy.deadline.saturating_duration_since(Instant::now());
                    std::thread::sleep(remaining.min(Duration::from_millis(50)));
                    if Instant::now() >= policy.deadline {
                        return Err(stage.fail("unavailable"));
                    }
                }
                (status, _) => return Err(stage.fail(status_reason(status))),
            }
        }
    }

    fn download(&self, hash: &str, mut file: File) -> Result<File, &'static str> {
        let deadline = Instant::now() + CALL_TIMEOUT;
        let request = if let Some(key) = &self.sealed {
            json!({"hash": key.address(hash).map_err(|_| "invalid blob identity")?, "sealed": true})
        } else {
            json!({"hash": hash})
        };
        let (status, answer) = self.api("POST", "/v1/blobs:get", request, deadline)?;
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
        let request = http::Request {
            executable: &self.curl,
            method: "GET",
            url,
            headers: &borrowed,
            body: Body::Empty,
            max_response: pass::MAX_BLOB_SIZE,
            deadline,
        };
        if let Some(key) = &self.sealed {
            let mut encrypted = Vec::new();
            let status =
                http::request(request, &mut encrypted).map_err(|_| "blob download failed")?;
            if status != 200 {
                return Err("blob download failed");
            }
            let plaintext = key
                .open(hash, encrypted)
                .map_err(|_| "blob verification failed")?;
            file.write_all(&plaintext)
                .map_err(|_| "cannot store blob")?;
        } else {
            let status = http::request(request, &mut file).map_err(|_| "blob download failed")?;
            if status != 200 {
                return Err("blob download failed");
            }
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

impl pass::StageCount {
    fn fail(&mut self, reason: &'static str) -> &'static str {
        self.failed += 1;
        reason
    }

    fn acknowledge(&mut self, status: u16) -> Result<(), &'static str> {
        if status == 204 {
            Ok(())
        } else {
            Err(self.fail(status_reason(status)))
        }
    }
}

fn retry_pause() -> Option<Duration> {
    use ring::rand::SecureRandom;

    const RANGE: u16 = 1000 - 250 + 1;
    let rng = ring::rand::SystemRandom::new();
    loop {
        let mut bytes = [0; 2];
        rng.fill(&mut bytes).ok()?;
        let draw = u16::from_ne_bytes(bytes);
        if draw < u16::MAX - u16::MAX % RANGE {
            return Some(Duration::from_millis(250 + u64::from(draw % RANGE)));
        }
    }
}

struct PublishBackpressure<'a> {
    progress: &'a Progress,
    sequence: u64,
    deadline: Instant,
    pause: &'a dyn Fn() -> Option<Duration>,
}

impl PublishBackpressure<'_> {
    fn retry(&self, stage: &mut pass::StageCount) -> Option<Instant> {
        if stage.retried >= 3 {
            return None;
        }
        let resume = Instant::now() + (self.pause)()?;
        let mut counts = self.progress.counts.lock().ok()?;
        loop {
            // Other flushes may start or end during the pause. The condvar
            // releases the lock while sleeping and wakes on new deadlines.
            let deadline = counts
                .flush_until
                .iter()
                .filter(|(target, _)| self.sequence <= *target)
                .map(|(_, deadline)| *deadline)
                .fold(self.deadline, Instant::min);
            let now = Instant::now();
            if resume.max(now) + Duration::from_secs(2) > deadline {
                return None;
            }
            if now >= resume {
                stage.retried += 1;
                return Some(deadline);
            }
            (counts, _) = self
                .progress
                .changed
                .wait_timeout(counts, resume - now)
                .ok()?;
        }
    }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        429 => "quota",
        400..=499 => "refused",
        _ => "unavailable",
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

fn valid_upload_headers(headers: &[(String, String)], size: u64) -> bool {
    let mut length = None;
    let mut precondition = None;
    for (name, value) in headers {
        let slot = if name.eq_ignore_ascii_case("content-length") {
            &mut length
        } else if name.eq_ignore_ascii_case("x-goog-if-generation-match") {
            &mut precondition
        } else {
            continue;
        };
        if slot.replace(value.as_str()).is_some() {
            return false;
        }
    }
    length == Some(size.to_string().as_str()) && precondition == Some("0")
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
    len: u64,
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
fn new_instance_id() -> Result<String, String> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "cannot create relay instance ID")?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut id = String::with_capacity(32);
    for byte in bytes {
        id.push(HEX[(byte >> 4) as usize] as char);
        id.push(HEX[(byte & 15) as usize] as char);
    }
    Ok(id)
}

struct DependencyLease {
    slots: Arc<AtomicUsize>,
    count: usize,
}

impl Drop for DependencyLease {
    fn drop(&mut self) {
        self.slots.fetch_sub(self.count, Ordering::AcqRel);
    }
}

struct PublicationStage {
    envelope: Envelope,
    total: usize,
    hashes: Vec<String>,
    pages: usize,
    touched: Instant,
    lease: DependencyLease,
}

struct CachedPathsets {
    expires: Instant,
    values: Vec<PathsetRef>,
    next_cursor: Option<String>,
}

type UseIdentity = (String, String, String, bool, Option<String>);

struct Server {
    instance_id: String,
    service: Arc<Service>,
    queue: mpsc::SyncSender<(u64, Work)>,
    vetoes: mpsc::SyncSender<(u64, Work)>,
    uses: mpsc::SyncSender<Arc<UseIdentity>>,
    progress: Arc<Progress>,
    directory: File,
    pathsets: Mutex<HashMap<(String, Option<String>), CachedPathsets>>,
    uploads: Mutex<HashMap<(i32, String), Upload>>,
    publications: Mutex<HashMap<String, PublicationStage>>,
    dependency_slots: Arc<AtomicUsize>,
    blob_states: Arc<Mutex<HashMap<String, bool>>>,
    blobs: Mutex<HashMap<String, Blob>>,
    budget: Arc<Mutex<Budget>>,
    stopped: AtomicBool,
    clients: AtomicUsize,
}

enum Work {
    Blob {
        hash: String,
        size: u64,
        file: Blob,
    },
    Publish {
        required_blobs: Vec<String>,
        _lease: DependencyLease,
        envelope: Envelope,
    },
    Contradict {
        key: String,
        signature: String,
    },
}

// The two FIFO workers can finish in either order. A later veto can never
// stand in for an earlier publication when checking a flush's target.
#[derive(Clone, Copy, Default, Eq, PartialEq)]
struct Delivered {
    ordinary: u64,
    vetoes: u64,
}

impl Delivered {
    fn advance(&mut self, veto: bool) {
        if veto {
            self.vetoes += 1;
        } else {
            self.ordinary += 1;
        }
    }

    fn total(self) -> u64 {
        self.ordinary + self.vetoes
    }

    fn covers(self, target: Self) -> bool {
        self.ordinary >= target.ordinary && self.vetoes >= target.vetoes
    }
}

#[derive(Default)]
struct Counts {
    queued: Delivered,
    done: Delivered,
    uses_in_flight: HashSet<Arc<UseIdentity>>,
    uses_queued: u64,
    uses_done: u64,
    publish_queued: u64,
    published: u64,
    publish_failed: u64,
    failed: u64,
    failure_reason: Option<pass::FailureReason>,
    stages: pass::Stages,
    flush_until: Vec<(u64, Instant)>,
    stopping: bool,
}

impl Counts {
    fn pending(&self) -> u64 {
        self.queued.total() - self.done.total()
    }
}

#[derive(Default)]
struct Progress {
    counts: Mutex<Counts>,
    changed: Condvar,
}

/// Refuse new work if nothing is waiting to be delivered.
fn stop_if_drained(progress: &Progress) -> bool {
    progress.counts.lock().is_ok_and(|mut counts| {
        let drained = counts.done == counts.queued && counts.uses_done >= counts.uses_queued;
        counts.stopping |= drained;
        drained
    })
}

fn drain_after_listener_failure(progress: &Progress) {
    let Ok(mut counts) = progress.counts.lock() else {
        return;
    };
    counts.stopping = true;
    while counts.done != counts.queued {
        let Ok(next) = progress.changed.wait(counts) else {
            return;
        };
        counts = next;
    }
}

fn enqueue(server: &Server, work: Work) -> Response {
    let Ok(mut counts) = server.progress.counts.lock() else {
        return failure("unavailable", "publish queue unavailable");
    };
    if counts.stopping {
        return failure("unavailable", "relay is stopping");
    }
    let is_publish = matches!(&work, Work::Publish { .. });
    let veto = matches!(&work, Work::Contradict { .. });
    // Keep the previous bound (one in flight plus QUEUE_LIMIT waiting),
    // reserving the last slot for a veto even when ordinary work is full.
    if counts.pending() >= QUEUE_LIMIT as u64 + u64::from(veto) {
        return failure("unavailable", "publish queue is full or unavailable");
    }
    let queue = if veto { &server.vetoes } else { &server.queue };
    let sequence = counts.queued.total() + 1;
    match queue.try_send((sequence, work)) {
        Ok(()) => {
            counts.queued.advance(veto);
            counts.publish_queued += u64::from(is_publish);
            Response::Queued {
                instance_id: server.instance_id.clone(),
            }
        }
        Err(_) => failure("unavailable", "publish queue is full or unavailable"),
    }
}

// A slow or unsupported use endpoint must never hold up a blob, publication or veto.
fn use_queue(
    service: &Arc<Service>,
    progress: &Arc<Progress>,
) -> mpsc::SyncSender<Arc<UseIdentity>> {
    let (tx, rx) = mpsc::sync_channel::<Arc<UseIdentity>>(USE_QUEUE_LIMIT);
    let service = Arc::clone(service);
    let progress = Arc::clone(progress);
    std::thread::spawn(move || {
        while let Ok(identity) = rx.recv() {
            let (key, signature, proof_hash, replay, environment) = identity.as_ref();
            // The fallback shares the original budget and only follows an explicit 400.
            let deadline = Instant::now() + Duration::from_secs(25);
            let mut body = json!({"key":key, "signature":signature, "proof_hash":proof_hash});
            if *replay {
                body["replay"] = Value::Bool(true);
            }
            if let Some(environment) = environment {
                body["environment"] = Value::String(environment.clone());
            }
            let mut result = service.api("POST", "/v1/passes:use", body.clone(), deadline);
            if environment.is_some() {
                for _ in 0..2 {
                    if !matches!(result, Ok((429, _))) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                    result = service.api("POST", "/v1/passes:use", body.clone(), deadline);
                }
            }
            if environment.is_some() && matches!(result, Ok((400, _))) {
                body.as_object_mut()
                    .expect("use body is an object")
                    .remove("environment");
                result = service.api("POST", "/v1/passes:use", body.clone(), deadline);
            }
            if *replay && matches!(result, Ok((400, _))) {
                body.as_object_mut()
                    .expect("use body is an object")
                    .remove("replay");
                let _ = service.api("POST", "/v1/passes:use", body, deadline);
            }
            if let Ok(mut counts) = progress.counts.lock() {
                // A later skip may refresh this proof again, even if this delivery failed.
                counts.uses_in_flight.remove(&identity);
                counts.uses_done += 1;
                progress.changed.notify_all();
            }
        }
    });
    tx
}

fn enqueue_use(server: &Server, key: String, signature: String, proof_hash: String) -> Response {
    enqueue_use_with_replay(server, key, signature, proof_hash, false, None)
}

fn enqueue_use_with_replay(
    server: &Server,
    key: String,
    signature: String,
    proof_hash: String,
    replay: bool,
    environment: Option<String>,
) -> Response {
    if key.is_empty()
        || key.len() > 250
        || !signature.strip_prefix("s-").is_some_and(valid_hash)
        || !valid_hash(&proof_hash)
    {
        return failure("invalid", "invalid pass identity");
    }
    let Ok(mut counts) = server.progress.counts.lock() else {
        return failure("unavailable", "use queue unavailable");
    };
    if counts.stopping {
        return failure("unavailable", "relay is stopping");
    }
    let identity = (key, signature, proof_hash, replay, environment);
    if !counts.uses_in_flight.contains(&identity) {
        if counts.pending() >= USE_QUEUE_LIMIT as u64 {
            return failure("unavailable", "use queue limit exceeded");
        }
        let identity = Arc::new(identity);
        if server.uses.try_send(Arc::clone(&identity)).is_err() {
            return failure("unavailable", "use queue is full or unavailable");
        }
        counts.uses_in_flight.insert(identity);
        counts.uses_queued += 1;
    }
    if replay {
        Response::ReplayQueued {
            instance_id: server.instance_id.clone(),
        }
    } else {
        Response::Queued {
            instance_id: server.instance_id.clone(),
        }
    }
}

fn publish_page(
    server: &Server,
    publication_id: String,
    envelope: Envelope,
    offset: u32,
    total: u32,
    page: Vec<String>,
) -> Response {
    let total = total as usize;
    let offset = offset as usize;
    if total > pass::MAX_PUBLISH_HASHES_PER_PAGE * pass::MAX_PUBLISH_PAGES {
        return failure(
            "too_large",
            "publication dependency limit exceeded (524288)",
        );
    }
    if page.len() > pass::MAX_PUBLISH_HASHES_PER_PAGE {
        return failure("too_large", "publication page limit exceeded (8192 hashes)");
    }
    if !pass::valid_instance(&publication_id)
        || !envelope.pathset.valid()
        || !valid_hash(&envelope.proof_hash)
        || !envelope
            .signature
            .strip_prefix("s-")
            .is_some_and(valid_hash)
        || !envelope.content.strip_prefix("c-").is_some_and(valid_hash)
        || envelope.key.is_empty()
        || total == 0
        || page.is_empty()
        || offset.checked_add(page.len()).is_none_or(|end| end > total)
        || page.iter().any(|hash| !valid_hash(hash))
        || page.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return failure("invalid", "invalid publication page");
    }
    let Ok(mut stages) = server.publications.lock() else {
        return failure("unavailable", "publication staging unavailable");
    };
    stages.retain(|_, stage| stage.touched.elapsed() < PARTIAL_IDLE);
    if offset == 0 {
        stages.remove(&publication_id);
        if stages.len() >= MAX_STAGED_PUBLICATIONS {
            return failure("unavailable", "too many staged publications");
        }
        let reserved =
            server
                .dependency_slots
                .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                    used.checked_add(total)
                        .filter(|next| *next <= MAX_DEPENDENCY_SLOTS)
                });
        if reserved.is_err() {
            return failure("unavailable", "publication dependency budget exceeded");
        }
        stages.insert(
            publication_id.clone(),
            PublicationStage {
                envelope: envelope.clone(),
                total,
                hashes: Vec::with_capacity(total),
                pages: 0,
                touched: Instant::now(),
                lease: DependencyLease {
                    slots: Arc::clone(&server.dependency_slots),
                    count: total,
                },
            },
        );
    }
    let Some(stage) = stages.get_mut(&publication_id) else {
        return failure("invalid", "publication was not started");
    };
    if stage.pages >= pass::MAX_PUBLISH_PAGES {
        stages.remove(&publication_id);
        return failure("too_large", "publication page limit exceeded (64 pages)");
    }
    if stage.envelope != envelope
        || stage.total != total
        || stage.hashes.len() != offset
        || stage
            .hashes
            .last()
            .zip(page.first())
            .is_some_and(|(last, first)| last >= first)
    {
        stages.remove(&publication_id);
        return failure("invalid", "publication pages are inconsistent");
    }
    stage.hashes.extend(page);
    stage.pages += 1;
    stage.touched = Instant::now();
    if stage.hashes.len() != total {
        return Response::Ok;
    }
    let Some(stage) = stages.remove(&publication_id) else {
        return failure("unavailable", "publication staging disappeared");
    };
    if stage
        .hashes
        .binary_search(&stage.envelope.proof_hash)
        .is_err()
        || stage
            .hashes
            .binary_search(&stage.envelope.pathset.blob_hash)
            .is_err()
    {
        return failure(
            "invalid",
            "publication omits a required proof or pathset blob",
        );
    }
    let known = server
        .blob_states
        .lock()
        .ok()
        .is_some_and(|states| stage.hashes.iter().all(|hash| states.contains_key(hash)));
    if !known {
        return failure(
            "invalid",
            "publication references a blob that was not queued",
        );
    }
    if let Ok(mut cache) = server.pathsets.lock() {
        cache.retain(|(key, _), _| key != &stage.envelope.key);
    }
    enqueue(
        server,
        Work::Publish {
            envelope: stage.envelope,
            required_blobs: stage.hashes,
            _lease: stage.lease,
        },
    )
}

fn delivery_queue(
    service: &Arc<Service>,
    progress: &Arc<Progress>,
    blob_states: &Arc<Mutex<HashMap<String, bool>>>,
    pause: impl Fn() -> Option<Duration> + Send + 'static,
) -> mpsc::SyncSender<(u64, Work)> {
    let (tx, rx) = mpsc::sync_channel(QUEUE_LIMIT);
    let service = Arc::clone(service);
    let progress = Arc::clone(progress);
    let blob_states = Arc::clone(blob_states);
    std::thread::spawn(move || work_queue(rx, service, progress, blob_states, pause));
    tx
}

fn work_queue(
    rx: mpsc::Receiver<(u64, Work)>,
    service: Arc<Service>,
    progress: Arc<Progress>,
    blob_states: Arc<Mutex<HashMap<String, bool>>>,
    pause: impl Fn() -> Option<Duration>,
) {
    while let Ok((sequence, work)) = rx.recv() {
        let is_publish = matches!(&work, Work::Publish { .. });
        let veto = matches!(&work, Work::Contradict { .. });
        let policy = PublishBackpressure {
            progress: &progress,
            sequence,
            deadline: Instant::now() + TRANSFER_TIMEOUT,
            pause: &pause,
        };
        let mut stages = pass::Stages::default();
        let result = match work {
            Work::Blob { hash, size, file } => {
                let result = service.upload(&hash, size, &file.file, &policy, &mut stages);
                if let Ok(mut states) = blob_states.lock() {
                    states.insert(hash, result.is_ok());
                }
                result
            }
            Work::Publish {
                envelope,
                required_blobs,
                _lease,
            } => {
                if !blob_states.lock().ok().is_some_and(|states| {
                    required_blobs
                        .iter()
                        .all(|hash| states.get(hash) == Some(&true))
                }) {
                    Err("an earlier blob failed")
                } else {
                    service.publish(envelope, required_blobs, &policy, &mut stages.publish)
                }
            }
            Work::Contradict { key, signature } => service
                .deliver(
                    "POST",
                    "/v1/contradictions",
                    json!({"key":key,"signature":signature}),
                    &policy,
                    &mut stages.contradict,
                )
                .and_then(|(status, _)| stages.contradict.acknowledge(status)),
        };
        if let Ok(mut counts) = progress.counts.lock() {
            counts.done.advance(veto);
            counts.stages.merge(&stages, u64::saturating_add);
            counts.published += u64::from(is_publish && result.is_ok());
            counts.publish_failed += u64::from(is_publish && result.is_err());
            counts.failed += u64::from(result.is_err());
            if let Err(reason) = result {
                use pass::FailureReason;
                let reason = match reason {
                    "too_large" => FailureReason::TooLarge,
                    "quota" => FailureReason::Quota,
                    "refused" => FailureReason::Refused,
                    _ => FailureReason::Unavailable,
                };
                let rank = |value| match value {
                    FailureReason::TooLarge => 3,
                    FailureReason::Quota => 2,
                    FailureReason::Refused => 1,
                    FailureReason::Unavailable => 0,
                };
                if counts
                    .failure_reason
                    .is_none_or(|old| rank(reason) > rank(old))
                {
                    counts.failure_reason = Some(reason);
                }
            }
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
    // Each worker drains the work it had accepted at the start of this flush.
    // Notices share the caller's deadline but never affect the delivery verdict.
    let uses = counts.uses_queued;
    let window = (target.total(), deadline);
    counts.flush_until.push(window);
    server.progress.changed.notify_all();
    while !counts.done.covers(target) || counts.uses_done < uses {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let Ok((next, _)) = server.progress.changed.wait_timeout(counts, remaining) else {
            return failure("unavailable", "publish queue unavailable");
        };
        counts = next;
    }
    if let Some(index) = counts.flush_until.iter().position(|entry| *entry == window) {
        counts.flush_until.swap_remove(index);
    }
    Response::Flushed {
        snapshot: pass::FlushSnapshot {
            instance_id: server.instance_id.clone(),
            publish_queued: counts.publish_queued,
            published: counts.published,
            publish_failed: counts.publish_failed,
            failed: counts.failed,
            pending: counts.pending(),
            failure_reason: counts.failure_reason,
            stages: counts.stages,
        },
    }
}

fn handle(mut stream: UnixStream, server: &Arc<Server>) {
    let Some(owner) = peer(&stream) else {
        return;
    };
    let started = Instant::now();
    let request = match pass::read_frame_until::<Request>(&mut stream, started + CALL_TIMEOUT) {
        Ok(request) => request,
        Err(_) => return,
    };
    let mut stop_after_reply = false;
    let response = match request {
        Request::Unsupported => failure("unsupported", pass::UNSUPPORTED_REQUEST),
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
        // Neither needs the service: the key is already here.
        Request::SignedRecipient => match &server.service.sealed {
            Some(key) => Response::SignedRecipient {
                recipient: key.signed_recipient(),
            },
            None => failure("unsealed", "no pass service key"),
        },
        Request::OpenSigned {
            repository,
            reference,
            sealed,
        } => match &server.service.sealed {
            Some(key) => match pass::decode_chunk(&sealed)
                .map_err(|_| "invalid pass record".to_string())
                .and_then(|bytes| key.open_signed(&repository, &reference, bytes))
            {
                Ok(plaintext) => Response::Opened {
                    plaintext: pass::encode_chunk(&plaintext),
                },
                Err(message) => failure("invalid_record", &message),
            },
            None => failure("unsealed", "no pass service key"),
        },
        _ if server.service.credentials.is_none() => {
            failure("unauthenticated", "no OIDC request credentials")
        }
        Request::Publish {
            publication_id,
            envelope,
            offset,
            total,
            required_blobs,
        } => publish_page(
            server,
            publication_id,
            envelope,
            offset,
            total,
            required_blobs,
        ),
        Request::Use {
            key,
            signature,
            proof_hash,
            replay,
            environment,
        } => {
            if replay
                && (!managed_origin(&server.service.origin)
                    || server.service.sealed.is_none()
                    || !matches!(
                        server.service.credentials.as_ref(),
                        Some(Auth::Github { .. })
                    ))
            {
                enqueue_use(server, key, signature, proof_hash)
            } else if replay {
                enqueue_use_with_replay(server, key, signature, proof_hash, true, environment)
            } else {
                enqueue_use_with_replay(server, key, signature, proof_hash, false, environment)
            }
        }
        Request::Contradict { key, signature } => {
            if let Ok(mut cache) = server.pathsets.lock() {
                cache.retain(|(cached, _), _| cached != &key);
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
        Request::Pathsets { key, cursor } => pathsets(server, key, cursor),
        Request::Candidates { key, cursor } => candidates(server, key, cursor),
        Request::BatchCandidates {
            queries,
            deadline_ms,
        } => match batch_deadline(started, deadline_ms) {
            Some(deadline) => batch_candidates(server, queries, deadline),
            None => failure("invalid", "invalid candidate deadline"),
        },
        Request::Receipts { jobs, deadline_ms } => match batch_deadline(started, deadline_ms) {
            Some(deadline) => receipts(&server.service, jobs, deadline),
            None => failure("invalid", "invalid receipt deadline"),
        },
        Request::Receipt {
            receipt,
            deadline_ms,
        } => {
            if deadline_ms == 0 || deadline_ms > MAX_FLUSH_MS {
                failure("invalid", "invalid receipt deadline")
            } else {
                submit_receipt(
                    &server.service,
                    receipt,
                    started + Duration::from_millis(deadline_ms),
                )
            }
        }
        Request::Find { key, probes } => find(server, key, probes),
        Request::Watch { .. } | Request::Unwatch { .. } => {
            failure("unsupported", "watch is not available")
        }
    };
    let _ = pass::write_frame_until(&mut stream, &response, Instant::now() + CALL_TIMEOUT);
    if stop_after_reply {
        server.stopped.store(true, Ordering::Release);
    }
}

fn batch_deadline(started: Instant, ms: u64) -> Option<Instant> {
    (ms > 0).then(|| started + Duration::from_millis(ms).min(CALL_TIMEOUT))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptBatchReply {
    results: Vec<ObjectReceipt>,
}

struct ObjectReceipt(WireReceipt);

impl<'de> Deserialize<'de> for ObjectReceipt {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = ObjectReceipt;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a receipt result object")
            }

            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                map: M,
            ) -> Result<Self::Value, M::Error> {
                WireReceipt::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    .map(ObjectReceipt)
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum WireReceipt {
    Found(WireFound),
    Unavailable(WireUnavailable),
    Absent(WireAbsent),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireFound {
    run_id: String,
    run_attempt: u64,
    job_id: String,
    sha: String,
    receipt: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireUnavailable {
    run_id: String,
    run_attempt: u64,
    job_id: String,
    refusal: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireAbsent {
    run_id: String,
    run_attempt: u64,
    job_id: String,
}

fn receipts(service: &Service, jobs: Vec<pass::ReceiptId>, deadline: Instant) -> Response {
    if service.sealed.is_none() || !pass::valid_receipt_ids(&jobs) {
        return failure("invalid", "invalid receipt request");
    }
    let body = json!({"sealed": true, "jobs": jobs}).to_string();
    let (status, bytes, _) = match service.request("POST", "/v1/receipts:batchGet", &body, deadline)
    {
        Ok(response) => response,
        Err(_) => return failure("unavailable", "receipt service unavailable"),
    };
    if status == 429 {
        return failure("rate_limited", "pass service rate limit exceeded");
    }
    if status != 200 || !bytes.trim_ascii_start().starts_with(b"{") {
        return failure("unavailable", "receipt service unavailable");
    }
    let Ok(reply) = serde_json::from_slice::<ReceiptBatchReply>(&bytes) else {
        return failure("unavailable", "invalid receipt response");
    };
    if reply.results.len() != jobs.len() {
        return failure("unavailable", "invalid receipt response");
    }
    let key = service.sealed.as_ref().expect("checked sealed service");
    let mut results = Vec::with_capacity(jobs.len());
    for (id, ObjectReceipt(entry)) in jobs.into_iter().zip(reply.results) {
        let (run_id, run_attempt, job_id, state) = match entry {
            WireReceipt::Absent(row) => (
                row.run_id,
                row.run_attempt,
                row.job_id,
                pass::ReceiptState::Absent,
            ),
            WireReceipt::Unavailable(row) if row.refusal == "unavailable" => (
                row.run_id,
                row.run_attempt,
                row.job_id,
                pass::ReceiptState::Unreadable,
            ),
            WireReceipt::Unavailable(_) => {
                return failure("unavailable", "invalid receipt response")
            }
            WireReceipt::Found(row) => {
                let state = (|| {
                    if row.receipt.len() > (pass::MAX_RECEIPT_BYTES * 4).div_ceil(3)
                        || row.sha.len() != 40
                        || !row
                            .sha
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    {
                        return None;
                    }
                    let ciphertext = pass::decode_chunk(&row.receipt).ok()?;
                    let plaintext = key
                        .open_receipt(&row.run_id, row.run_attempt, ciphertext)
                        .ok()?;
                    if !plaintext.trim_ascii_start().starts_with(b"{") {
                        return None;
                    }
                    let receipt: pass::JobReceipt = serde_json::from_slice(&plaintext).ok()?;
                    (receipt.valid() && receipt.sha == row.sha)
                        .then_some(pass::ReceiptState::Found { receipt })
                })()
                .unwrap_or(pass::ReceiptState::Unreadable);
                (row.run_id, row.run_attempt, row.job_id, state)
            }
        };
        if id.run_id != run_id || id.run_attempt != run_attempt || id.job_id != job_id {
            return failure("unavailable", "invalid receipt response");
        }
        results.push(pass::ReceiptRecord { id, state });
    }
    Response::Receipts { results }
}

fn submit_receipt(service: &Service, receipt: pass::JobReceipt, deadline: Instant) -> Response {
    let Some(key) = &service.sealed else {
        return failure("unsupported", "sealed receipts unavailable");
    };
    let (Some(run_id), Some(attempt), Some(job), Some(sha)) = (
        std::env::var("GITHUB_RUN_ID").ok(),
        std::env::var("GITHUB_RUN_ATTEMPT").ok().and_then(|v| {
            let attempt = v.parse::<u64>().ok()?;
            (attempt > 0 && v == attempt.to_string()).then_some(attempt)
        }),
        std::env::var("GITHUB_JOB").ok(),
        std::env::var("GITHUB_SHA").ok(),
    ) else {
        return failure("unavailable", "job identity unavailable");
    };
    if !receipt.valid() || receipt.job != job || receipt.sha != sha {
        return failure("invalid", "job identity mismatch");
    }
    let Ok(plaintext) = serde_json::to_vec(&receipt) else {
        return failure("invalid", "invalid receipt");
    };
    let Ok(sealed) = key.seal_receipt(&run_id, attempt, plaintext) else {
        return failure("invalid", "invalid receipt");
    };
    let body = json!({"sealed": true, "receipt": pass::encode_chunk(&sealed)}).to_string();
    match service.request("POST", "/v1/receipts", &body, deadline) {
        Ok((204, bytes, _)) if bytes.is_empty() => Response::Ok,
        _ => failure("unavailable", "receipt service unavailable"),
    }
}

fn batch_candidates(
    server: &Server,
    mut queries: Vec<pass::CandidateQuery>,
    deadline: Instant,
) -> Response {
    #[derive(Serialize)]
    struct BatchRequest<'a> {
        entries: &'a [pass::CandidateQuery],
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BatchReply {
        results: Vec<pass::BatchResult>,
    }

    if !pass::valid_queries(&queries) {
        return failure("invalid", "invalid candidate batch");
    }
    // Keep the original names off the wire. Check the exact index keys we
    // sent, including their order, before restoring names for the caller.
    let service = &server.service;
    let mut original = Vec::new();
    if service.sealed.is_none() && queries.iter().any(|query| query.environment.is_some()) {
        return failure("invalid", "managed pass service required");
    }
    if service.sealed.is_some() {
        original.reserve(queries.len());
        for query in &mut queries {
            let wire = service.wire_key(&query.key);
            original.push(std::mem::replace(&mut query.key, wire));
            if let Some(environment) = &query.environment {
                let Some(sealed) = service.sealed.as_ref() else {
                    return failure("invalid", "managed pass service required");
                };
                let Ok(wire) = sealed.environment(environment) else {
                    return failure("invalid", "invalid job environment");
                };
                query.environment = Some(wire);
            }
        }
    }
    let Ok(body) = serde_json::to_string(&BatchRequest { entries: &queries }) else {
        return failure("invalid", "invalid candidate batch");
    };
    match service.request("POST", "/v1/passes:batchCandidates", &body, deadline) {
        Ok((200, bytes, _)) => {
            // A Value would collapse duplicate echoes before we could check them.
            if !bytes.trim_ascii_start().starts_with(b"{") {
                return failure("unavailable", "invalid service response");
            }
            let Ok(BatchReply { mut results }) = serde_json::from_slice(&bytes) else {
                return failure("unavailable", "invalid service response");
            };
            if !pass::valid_batch(&queries, &results) {
                return failure("unavailable", "invalid service response");
            }
            for (result, key) in results.iter_mut().zip(original) {
                result.key = key;
            }
            Response::BatchCandidates { results }
        }
        Ok((429, _, Refusal::Admission)) => {
            failure("admission_limited", "pass service rate limit exceeded")
        }
        Ok((429, _, _)) => failure("rate_limited", "pass service rate limit exceeded"),
        Ok((404, _, Refusal::Empty)) => failure("unsupported", pass::BATCH_UNSUPPORTED),
        _ => failure("unavailable", "pass service unavailable"),
    }
}

fn candidates(server: &Server, key: String, cursor: Option<String>) -> Response {
    if cursor
        .as_deref()
        .is_some_and(|value| !pass::valid_candidate_cursor(value))
    {
        return failure("invalid", "invalid candidate cursor");
    }
    match server.service.api(
        "POST",
        "/v1/passes:candidates",
        json!({"key": key, "cursor": cursor}),
        Instant::now() + CALL_TIMEOUT,
    ) {
        Ok((200, value)) => match serde_json::from_value::<pass::CandidatePage>(value) {
            Ok(page)
                if pass::valid_candidate_page(
                    &page.candidates,
                    cursor.as_deref(),
                    page.next_cursor.as_deref(),
                ) =>
            {
                Response::Candidates {
                    candidates: page.candidates,
                    next_cursor: page.next_cursor,
                }
            }
            _ => failure("unavailable", "invalid service response"),
        },
        Ok((429, _)) => failure("rate_limited", "pass service rate limit exceeded"),
        _ => failure("unavailable", "pass service unavailable"),
    }
}

fn find(server: &Server, key: String, probes: Vec<pass::Probe>) -> Response {
    if probes.len() > 16 {
        return failure("invalid", "pass probe limit exceeded (16)");
    }
    if probes.iter().any(|probe| {
        !valid_cursor(&probe.pathset) || !probe.content.strip_prefix("c-").is_some_and(valid_hash)
    }) {
        return failure("invalid", "invalid pass probe");
    }
    match server.service.api(
        "POST",
        "/v1/passes:find",
        json!({"key":key,"probes":probes}),
        Instant::now() + CALL_TIMEOUT,
    ) {
        Ok((200, value)) => match serde_json::from_value::<Vec<pass::Pass>>(
            value.get("passes").cloned().unwrap_or(Value::Null),
        ) {
            Ok(passes) if passes.len() > 256 => {
                failure("unavailable", "pass candidate limit exceeded")
            }
            Ok(passes) if passes.iter().all(pass::Pass::valid) => Response::Found { passes },
            _ => failure("unavailable", "invalid service response"),
        },
        Ok((429, _)) => failure("unavailable", "pass service rate limit exceeded"),
        Ok((503, Value::String(reason))) => failure("unavailable", &reason),
        _ => failure("unavailable", "pass service unavailable"),
    }
}

fn pathsets(server: &Server, key: String, cursor: Option<String>) -> Response {
    if cursor
        .as_deref()
        .is_some_and(|cursor| !valid_cursor(cursor))
    {
        return failure("invalid", "invalid pathset cursor");
    }
    let cache_key = (key.clone(), cursor.clone());
    if let Ok(cache) = server.pathsets.lock() {
        if let Some(page) = cache.get(&cache_key) {
            if page.expires > Instant::now() {
                return Response::Pathsets {
                    pathsets: page.values.clone(),
                    next_cursor: page.next_cursor.clone(),
                };
            }
        }
    }
    let body = match &cursor {
        Some(cursor) => json!({"key":key,"cursor":cursor}),
        None => json!({"key":key}),
    };
    match server
        .service
        .api("POST", "/v1/pathsets", body, Instant::now() + CALL_TIMEOUT)
    {
        Ok((200, value)) => {
            let pathsets = match serde_json::from_value::<Vec<PathsetRef>>(
                value.get("pathsets").cloned().unwrap_or(Value::Null),
            ) {
                Ok(pathsets) if pathsets.len() > 16 => {
                    return failure("unavailable", "pathset page limit exceeded (16)");
                }
                Ok(pathsets)
                    if pathsets.iter().all(PathsetRef::valid)
                        && pathsets.windows(2).all(|pair| pair[0].id < pair[1].id)
                        && cursor.as_ref().is_none_or(|before| {
                            pathsets.first().is_none_or(|first| &first.id > before)
                        }) =>
                {
                    pathsets
                }
                _ => return failure("unavailable", "invalid service response"),
            };
            let next_cursor = match value.get("next_cursor") {
                None | Some(Value::Null) => None,
                Some(Value::String(next))
                    if valid_cursor(next) && cursor.as_ref().is_none_or(|before| next > before) =>
                {
                    Some(next.clone())
                }
                _ => return failure("unavailable", "invalid service cursor"),
            };
            if let Ok(mut cache) = server.pathsets.lock() {
                if cache.len() >= 256 {
                    cache.clear();
                }
                cache.insert(
                    cache_key,
                    CachedPathsets {
                        expires: Instant::now() + Duration::from_secs(1),
                        values: pathsets.clone(),
                        next_cursor: next_cursor.clone(),
                    },
                );
            }
            Response::Pathsets {
                pathsets,
                next_cursor,
            }
        }
        Ok((429, _)) => failure("unavailable", "pass service rate limit exceeded"),
        _ => failure("unavailable", "pass service unavailable"),
    }
}

fn valid_cursor(cursor: &str) -> bool {
    cursor.strip_prefix("ps-").is_some_and(valid_hash)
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
    if let Ok(mut publications) = server.publications.lock() {
        publications.retain(|_, stage| stage.touched.elapsed() < PARTIAL_IDLE);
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
    if !valid_hash(&hash) {
        return failure("invalid", "invalid blob identity");
    }
    if total > pass::MAX_BLOB_SIZE {
        return failure("too_large", "pass blob exceeds 64 MiB");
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
        len: total,
        _lease: upload.lease,
    });
    let Ok(mut states) = server.blob_states.lock() else {
        return failure("unavailable", "blob status unavailable");
    };
    if !states.contains_key(&hash) && states.len() >= MAX_TRACKED_BLOBS {
        return failure("unavailable", "blob status budget exceeded");
    }
    let previous = states.insert(hash.clone(), false);
    let result = enqueue(
        server,
        Work::Blob {
            hash: hash.clone(),
            size: total,
            file: Arc::clone(&file),
        },
    );
    if !matches!(result, Response::Queued { .. }) {
        match previous {
            Some(previous) => {
                states.insert(hash, previous);
            }
            None => {
                states.remove(&hash);
            }
        }
        return result;
    }
    drop(states);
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
                len: size,
                _lease: lease,
            });
            if let Ok(mut blobs) = server.blobs.lock() {
                blobs.insert(hash.to_owned(), Arc::clone(&file));
            }
            file
        }
    };
    let total = file.len;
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

    const ADMISSION: &str = r#"{"refusal":"admission"}"#;

    fn reply(stream: &mut TcpStream, status: u16, body: &str) {
        write!(
            stream,
            "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
    }

    fn scripted_service(
        listener: TcpListener,
        responses: Vec<(u16, String)>,
    ) -> std::thread::JoinHandle<Vec<Vec<u8>>> {
        listener.set_nonblocking(true).unwrap();
        std::thread::spawn(move || {
            let mut requests = Vec::new();
            for (status, body) in responses {
                let end = Instant::now() + CALL_TIMEOUT;
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                && Instant::now() < end =>
                        {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(e) => panic!("request {}: {e}", requests.len() + 1),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                requests.push(read_request(&mut stream));
                reply(&mut stream, status, &body);
            }
            requests
        })
    }

    #[test]
    fn receipt_batch_checks_echo_and_decrypts_only_valid_matching_records() {
        let vectors: Value =
            serde_json::from_str(include_str!("../collector/schema/job-receipt-vectors.json"))
                .unwrap();
        let jobs: Vec<pass::ReceiptId> =
            serde_json::from_value(vectors["get"]["jobs"].clone()).unwrap();
        let opaque = vectors["put"]["receipt"].as_str().unwrap();
        assert_eq!(pass::decode_chunk(opaque).unwrap().len(), 48);
        let secret = crate::seal::new_key().unwrap();
        let key = crate::seal::Key::parse(&secret).unwrap();
        let record = pass::JobReceipt {
            v: 1,
            job: "test".into(),
            sha: "a".repeat(40),
            leg: None,
            outcomes: vec![pass::ReceiptOutcome::Unknown {
                key: format!("sh-{}", "b".repeat(20)),
            }],
            sources: vec![],
        };
        let ciphertext = key
            .seal_receipt("10", 1, serde_json::to_vec(&record).unwrap())
            .unwrap();
        let mut good = vectors["reply"].clone();
        good["results"][0]["receipt"] = json!(pass::encode_chunk(&ciphertext));
        let mut changed_sha = good.clone();
        changed_sha["results"][0]["sha"] = json!("c".repeat(40));
        let mut wrong_echo = good.clone();
        wrong_echo["results"][0]["job_id"] = json!("22");
        let mut truncated = good.clone();
        truncated["results"].as_array_mut().unwrap().pop();
        let mut invalid_padding = good.clone();
        invalid_padding["results"][0]["receipt"] =
            json!(format!("{}=", pass::encode_chunk(&ciphertext)));
        let mut unavailable = good.clone();
        unavailable["results"][0] =
            json!({"run_id":"10","run_attempt":1,"job_id":"20","refusal":"unavailable"});
        let responses = vec![
            (200, good.to_string()),
            (200, changed_sha.to_string()),
            (200, wrong_echo.to_string()),
            (200, truncated.to_string()),
            (200, invalid_padding.to_string()),
            (200, unavailable.to_string()),
            (404, String::new()),
            (200, r#"{"results":[{"run_id":"10","run_id":"10","run_attempt":1,"job_id":"20"},{"run_id":"10","run_attempt":2,"job_id":"21"}]}"#.into()),
            (200, r#"{"results":[["10",1,"20"],{"run_id":"10","run_attempt":2,"job_id":"21"}]}"#.into()),
        ];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = scripted_service(listener, responses);
        let service = Service {
            origin,
            curl: resolve_curl().unwrap(),
            credentials: Some(Auth::Fixed("header.payload.signature".into())),
            sealed: Some(key),
            token: Mutex::new(None),
        };
        let call = || {
            receipts(
                &service,
                jobs.clone(),
                Instant::now() + Duration::from_secs(3),
            )
        };
        assert!(matches!(call(), Response::Receipts { results } if
            matches!(&results[0].state, pass::ReceiptState::Found { receipt } if receipt == &record)
            && matches!(&results[1].state, pass::ReceiptState::Absent)));
        assert!(
            matches!(call(), Response::Receipts { results } if matches!(&results[0].state, pass::ReceiptState::Unreadable))
        );
        assert!(matches!(call(), Response::Error { .. }));
        assert!(matches!(call(), Response::Error { .. }));
        assert!(
            matches!(call(), Response::Receipts { results } if matches!(&results[0].state, pass::ReceiptState::Unreadable))
        );
        assert!(
            matches!(call(), Response::Receipts { results } if matches!(&results[0].state, pass::ReceiptState::Unreadable))
        );
        assert!(matches!(call(), Response::Error { .. }));
        assert!(matches!(call(), Response::Error { .. }));
        assert!(matches!(call(), Response::Error { .. }));
        for request in server.join().unwrap() {
            assert_eq!(request_body(&request), vectors["get"]);
        }
    }

    #[test]
    fn collision_requires_a_promoted_object() {
        for (responses, expected) in [
            (
                vec![
                    (404, ""),
                    (429, ADMISSION),
                    (
                        200,
                        r#"{"url":"https://example.invalid/blob","headers":{}}"#,
                    ),
                ],
                true,
            ),
            (vec![(404, ""), (503, "")], false),
            (vec![(200, r#"{"url":"","headers":{}}"#)], false),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let retries = responses.iter().filter(|(code, _)| *code == 429).count() as u64;
            let server = scripted_service(
                listener,
                responses
                    .into_iter()
                    .map(|(status, body)| (status, body.into()))
                    .collect(),
            );
            let service = Service {
                sealed: None,
                origin,
                curl: resolve_curl().unwrap(),
                credentials: Some(Auth::Fixed("header.payload.signature".into())),
                token: Mutex::new(None),
            };
            let address = "a".repeat(64);
            let mut upload = pass::StageCount::default();
            assert_eq!(
                service
                    .confirm_promoted_blob(
                        &address,
                        &PublishBackpressure {
                            progress: &Progress::default(),
                            sequence: 1,
                            deadline: Instant::now() + Duration::from_secs(3),
                            pause: &|| Some(Duration::ZERO),
                        },
                        &mut upload,
                    )
                    .is_ok(),
                expected
            );
            assert_eq!(upload.retried, retries);
            assert_eq!(upload.failed, u64::from(!expected));
            for request in server.join().unwrap() {
                let request = String::from_utf8(request).unwrap();
                assert!(request.starts_with("POST /v1/blobs:get "));
                let body: Value =
                    serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
                assert_eq!(body, json!({"hash": address, "sealed": true}));
            }
        }
    }

    #[test]
    fn collision_confirmation_honors_the_existing_deadline() {
        let service = Service {
            sealed: None,
            origin: "http://127.0.0.1:1".into(),
            curl: resolve_curl().unwrap(),
            credentials: Some(Auth::Fixed("header.payload.signature".into())),
            token: Mutex::new(None),
        };
        assert_eq!(
            service.confirm_promoted_blob(
                &"a".repeat(64),
                &PublishBackpressure {
                    progress: &Progress::default(),
                    sequence: 1,
                    deadline: Instant::now(),
                    pause: &|| Some(Duration::ZERO),
                },
                &mut pass::StageCount::default(),
            ),
            Err("unavailable")
        );
    }

    #[test]
    fn fixed_bearer_is_validated_and_never_refreshed() {
        assert!(crate::hosted::valid_token("header.payload.signature"));
        for value in ["", "a.b", "a..c", "a.b.c.d", "a.b.c=", "a.b c.d"] {
            assert!(!crate::hosted::valid_token(value));
        }
        assert!(!crate::hosted::valid_token(&format!(
            "{}.b.c",
            "a".repeat(8190)
        )));
        let (origin, server) = fake_service(401, Duration::ZERO);
        let service = Service {
            sealed: None,
            origin,
            curl: resolve_curl().unwrap(),
            credentials: Some(Auth::Fixed("header.payload.signature".into())),
            token: Mutex::new(None),
        };
        assert!(matches!(
            service.api(
                "POST",
                "/v1/passes:find",
                json!({}),
                Instant::now() + CALL_TIMEOUT
            ),
            Err("unauthenticated")
        ));
        let request = server.join().unwrap();
        let authorization = format!(
            "authorization: bearer {}",
            ["header", "payload", "signature"].join(".")
        );
        assert!(String::from_utf8_lossy(&request)
            .to_ascii_lowercase()
            .contains(&authorization));
    }

    fn fake_body(status: u16, body: String) -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_request(&mut stream);
            write!(
                stream,
                "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });
        (origin, thread)
    }

    fn fixture(origin: String) -> Server {
        fixture_with_pause(origin, || Some(Duration::ZERO))
    }

    fn fixture_with_pause(
        origin: String,
        pause: impl Fn() -> Option<Duration> + Send + 'static,
    ) -> Server {
        let service = Arc::new(Service {
            sealed: None,
            origin,
            curl: resolve_curl().unwrap(),
            credentials: Some(Auth::Github {
                credentials: Credentials::from_parts("fixture-url".into(), "fixture-token".into()),
                audience: "https://passes.example.org".into(),
            }),
            token: Mutex::new(Some((
                "header.payload.signature".into(),
                Instant::now() + Duration::from_secs(60),
            ))),
        });
        let progress = Arc::new(Progress::default());
        let blob_states = Arc::new(Mutex::new(HashMap::new()));
        Server {
            instance_id: "0".repeat(32),
            queue: delivery_queue(&service, &progress, &blob_states, pause),
            vetoes: delivery_queue(&service, &progress, &blob_states, || Some(Duration::ZERO)),
            uses: use_queue(&service, &progress),
            service,
            progress,
            directory: File::open(std::env::temp_dir()).unwrap(),
            pathsets: Mutex::new(HashMap::new()),
            uploads: Mutex::new(HashMap::new()),
            publications: Mutex::new(HashMap::new()),
            dependency_slots: Arc::new(AtomicUsize::new(0)),
            blob_states,
            budget: Arc::new(Mutex::new(Budget::default())),
            blobs: Mutex::new(HashMap::new()),
            stopped: AtomicBool::new(false),
            clients: AtomicUsize::new(0),
        }
    }

    #[test]
    fn managed_wire_hashes_environment_for_publication_and_replay() {
        let secret = crate::seal::new_key().unwrap();
        let key = crate::seal::Key::parse(&secret).unwrap();
        let service = Service {
            origin: "https://stoop.build".into(),
            curl: resolve_curl().unwrap(),
            credentials: None,
            sealed: Some(key),
            token: Mutex::new(None),
        };
        let environment = format!("je-{}", "0".repeat(64));
        for endpoint in ["/v1/passes", "/v1/passes:use"] {
            let mut body = if endpoint == "/v1/passes" {
                serde_json::to_value(envelope()).unwrap()
            } else {
                json!({"key":"key","signature":format!("s-{}", "2".repeat(64)), "proof_hash":"1".repeat(64)})
            };
            body["environment"] = json!(environment);
            let wire: Value =
                serde_json::from_str(&service.wire_body(endpoint, body).unwrap()).unwrap();
            assert_eq!(
                wire["environment"],
                service
                    .sealed
                    .as_ref()
                    .unwrap()
                    .environment(&environment)
                    .unwrap()
            );
            assert_ne!(wire["environment"], environment);
        }
    }

    fn envelope() -> Envelope {
        Envelope {
            key: "key".into(),
            signature: format!("s-{}", "2".repeat(64)),
            pathset: PathsetRef {
                id: format!("ps-{}", "0".repeat(64)),
                blob_hash: "0".repeat(64),
            },
            content: format!("c-{}", "3".repeat(64)),
            proof_hash: "1".repeat(64),
            created: 1,
            duration_ms: None,
            repair_logless: false,
            environment: None,
        }
    }

    fn queued(server: &Server) -> Response {
        Response::Queued {
            instance_id: server.instance_id.clone(),
        }
    }

    fn publication(server: &Server, envelope: Envelope, required_blobs: Vec<String>) -> Work {
        let count = required_blobs.len();
        server.dependency_slots.fetch_add(count, Ordering::Relaxed);
        Work::Publish {
            envelope,
            required_blobs,
            _lease: DependencyLease {
                slots: Arc::clone(&server.dependency_slots),
                count,
            },
        }
    }

    fn flushed(
        server: &Server,
        queued: u64,
        published: u64,
        publish_failed: u64,
        failed: u64,
        pending: u64,
    ) -> Response {
        Response::Flushed {
            snapshot: pass::FlushSnapshot {
                instance_id: server.instance_id.clone(),
                publish_queued: queued,
                published,
                publish_failed,
                failed,
                pending,
                failure_reason: (failed > 0).then_some(pass::FailureReason::Unavailable),
                stages: pass::Stages::default(),
            },
        }
    }

    fn request_body(request: &[u8]) -> Value {
        let (_, body) = std::str::from_utf8(request)
            .unwrap()
            .split_once("\r\n\r\n")
            .unwrap();
        serde_json::from_str(body).unwrap()
    }

    fn published_body(hashes: &[String]) -> Value {
        let (origin, service) = fake_service(204, Duration::ZERO);
        let server = fixture(origin);
        {
            let mut states = server.blob_states.lock().unwrap();
            for hash in hashes {
                states.insert(hash.clone(), true);
            }
        }
        let mut envelope = envelope();
        envelope.proof_hash = hashes[1].clone();
        let publication_id = "1".repeat(32);
        let total = hashes.len() as u32;
        for (index, page) in hashes.chunks(pass::MAX_PUBLISH_HASHES_PER_PAGE).enumerate() {
            let offset = index * pass::MAX_PUBLISH_HASHES_PER_PAGE;
            let result = publish_page(
                &server,
                publication_id.clone(),
                envelope.clone(),
                offset as u32,
                total,
                page.to_vec(),
            );
            if offset + page.len() == hashes.len() {
                assert_eq!(result, queued(&server));
            } else {
                assert_eq!(result, Response::Ok);
            }
        }
        assert_eq!(flush(&server, 3000), flushed(&server, 1, 1, 0, 0, 0));
        assert_eq!(server.dependency_slots.load(Ordering::Acquire), 0);
        let request = service.join().unwrap();
        assert!(request.starts_with(b"PUT /v1/passes "));
        request_body(&request)
    }

    #[test]
    fn a_full_dependency_page_is_sent_to_the_service() {
        let hashes: Vec<String> = (0..pass::MAX_PUBLISH_HASHES_PER_PAGE)
            .map(|value| format!("{value:064x}"))
            .collect();
        assert_eq!(published_body(&hashes)["blobs"], json!(hashes));
    }

    #[test]
    fn paged_publication_handles_more_than_one_frame_of_hashes() {
        let hashes: Vec<String> = (0..131_073u32)
            .map(|value| format!("{value:064x}"))
            .collect();
        assert!(serde_json::to_vec(&hashes).unwrap().len() > pass::MAX_FRAME);
        assert!(published_body(&hashes).get("blobs").is_none());
    }

    #[test]
    fn publication_pages_reject_gaps_and_release_abandoned_budget() {
        let server = fixture("http://127.0.0.1:1".into());
        let publication_id = "1".repeat(32);
        let hash = "0".repeat(64);
        assert_eq!(
            publish_page(
                &server,
                publication_id.clone(),
                envelope(),
                0,
                2,
                vec![hash]
            ),
            Response::Ok
        );
        assert!(matches!(
            publish_page(
                &server,
                publication_id.clone(),
                envelope(),
                2,
                2,
                vec!["1".repeat(64)]
            ),
            Response::Error { .. }
        ));
        {
            let mut stages = server.publications.lock().unwrap();
            stages.get_mut(&publication_id).unwrap().touched =
                Instant::now() - PARTIAL_IDLE - Duration::from_secs(1);
        }
        expire_uploads(&server);
        assert!(server.publications.lock().unwrap().is_empty());
        assert_eq!(server.dependency_slots.load(Ordering::Acquire), 0);
    }

    #[test]
    fn publication_caps_return_explicit_reasons() {
        let server = fixture("http://127.0.0.1:1".into());
        let id = "1".repeat(32);
        let hash = "0".repeat(64);
        assert!(matches!(
            publish_page(&server, id.clone(), envelope(), 0, 524_289, vec![hash.clone()]),
            Response::Error { code, message } if code == "too_large" && message.contains("524288")
        ));
        assert!(matches!(
            publish_page(&server, id.clone(), envelope(), 0, 8193, vec![hash; 8193]),
            Response::Error { code, message } if code == "too_large" && message.contains("8192")
        ));
        for offset in 0..64u32 {
            assert_eq!(
                publish_page(
                    &server,
                    id.clone(),
                    envelope(),
                    offset,
                    65,
                    vec![format!("{offset:064x}")]
                ),
                Response::Ok
            );
        }
        assert!(matches!(
            publish_page(&server, id, envelope(), 64, 65, vec![format!("{:064x}", 64)]),
            Response::Error { code, message } if code == "too_large" && message.contains("64 pages")
        ));
        assert_eq!(server.dependency_slots.load(Ordering::Acquire), 0);
    }

    #[test]
    fn publication_rejects_missing_required_blob() {
        let server = fixture("http://127.0.0.1:1".into());
        let response = publish_page(
            &server,
            "1".repeat(32),
            envelope(),
            0,
            1,
            vec!["0".repeat(64)],
        );
        assert!(matches!(response, Response::Error { code, .. } if code == "invalid"));
        assert_eq!(server.dependency_slots.load(Ordering::Acquire), 0);
    }

    #[test]
    fn oversized_blob_reports_the_actual_limit() {
        let server = fixture("http://127.0.0.1:1".into());
        assert_eq!(
            blob_put(&server, 1, "0".repeat(64), 0, pass::MAX_BLOB_SIZE + 1, ""),
            failure("too_large", "pass blob exceeds 64 MiB")
        );
        assert_eq!(server.budget.lock().unwrap().files, 0);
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
            len: 0,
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
    fn replay_use_falls_back_once_only_on_explicit_400() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = fixture(format!("http://{}", listener.local_addr().unwrap()));
        let pass = envelope();
        assert!(matches!(
            enqueue_use_with_replay(
                &server,
                pass.key,
                pass.signature,
                pass.proof_hash,
                true,
                None
            ),
            Response::ReplayQueued { .. }
        ));
        let service = std::thread::spawn(move || {
            let (mut first, _) = listener.accept().unwrap();
            assert_eq!(request_body(&read_request(&mut first))["replay"], true);
            first
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
            let (mut second, _) = listener.accept().unwrap();
            assert!(request_body(&read_request(&mut second))
                .get("replay")
                .is_none());
            second
                .write_all(b"HTTP/1.1 204 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .unwrap();
        });
        assert_eq!(flush(&server, 3000), flushed(&server, 0, 0, 0, 0, 0));
        service.join().unwrap();
    }

    #[test]
    fn a_pending_or_failed_use_does_not_count_as_a_delivery() {
        let (origin, service) = fake_service(503, Duration::from_millis(250));
        let server = fixture(origin);
        let pass = envelope();
        assert_eq!(
            enqueue_use(&server, pass.key, pass.signature, pass.proof_hash),
            queued(&server)
        );
        assert_eq!(flush(&server, 0), flushed(&server, 0, 0, 0, 0, 0));
        assert_eq!(flush(&server, 3000), flushed(&server, 0, 0, 0, 0, 0));
        let request = service.join().unwrap();
        assert!(request.starts_with(b"POST /v1/passes:use "));
    }

    #[test]
    fn flush_drains_distinct_slow_uses_while_publication_proceeds() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = fixture(format!("http://{}", listener.local_addr().unwrap()));
        let notice = |hash: &str| {
            let pass = envelope();
            assert_eq!(
                enqueue_use(&server, pass.key, pass.signature, hash.repeat(64)),
                queued(&server)
            );
        };
        notice("1");
        let (mut first, _) = listener.accept().unwrap();
        assert!(read_request(&mut first).starts_with(b"POST /v1/passes:use "));
        notice("1"); // Already in flight.
        notice("2");
        assert_eq!(
            enqueue(&server, publication(&server, envelope(), Vec::new())),
            queued(&server)
        );
        let (mut publish, _) = listener.accept().unwrap();
        assert!(read_request(&mut publish).starts_with(b"PUT /v1/passes "));
        let success = b"HTTP/1.1 204 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        publish.write_all(success).unwrap();

        // Each request fits its timeout; together they need more than one.
        let service = std::thread::spawn(move || {
            let delay = CALL_TIMEOUT * 3 / 5;
            std::thread::sleep(delay);
            first.write_all(success).unwrap();
            let (mut second, _) = listener.accept().unwrap();
            assert_eq!(
                request_body(&read_request(&mut second))["proof_hash"],
                "2".repeat(64)
            );
            std::thread::sleep(delay);
            second.write_all(success).unwrap();
        });
        assert_eq!(flush(&server, 10_000), flushed(&server, 1, 1, 0, 0, 0));
        let counts = server.progress.counts.lock().unwrap();
        assert_eq!((counts.uses_queued, counts.uses_done), (2, 2));
        assert!(counts.uses_in_flight.is_empty());
        drop(counts);
        service.join().unwrap();
    }

    #[test]
    fn slow_publish_stays_queued_after_flush_timeout() {
        let (origin, service) = fake_service(204, Duration::from_millis(250));
        let server = fixture(origin);
        assert_eq!(
            enqueue(&server, publication(&server, envelope(), Vec::new())),
            queued(&server)
        );
        assert_eq!(flush(&server, 20), flushed(&server, 1, 0, 0, 0, 1));
        assert_eq!(flush(&server, 3000), flushed(&server, 1, 1, 0, 0, 0));
        let request = service.join().unwrap();
        assert!(request.starts_with(b"PUT /v1/passes HTTP/1.1\r\n"));
    }

    #[test]
    fn fatal_listener_error_drains_accepted_work_and_closes_admission() {
        let (origin, service) = fake_service(204, Duration::from_millis(100));
        let server = fixture(origin);
        assert_eq!(
            enqueue(&server, publication(&server, envelope(), Vec::new())),
            queued(&server)
        );
        drain_after_listener_failure(&server.progress);
        assert_eq!(flush(&server, 0), flushed(&server, 1, 1, 0, 0, 0));
        assert!(matches!(
            enqueue(&server, publication(&server, envelope(), Vec::new())),
            Response::Error { code, .. } if code == "unavailable"
        ));
        service.join().unwrap();
    }

    #[test]
    fn absent_pathsets_fail_wide_not_as_a_cache_miss() {
        let (origin, service) = fake_service(404, Duration::ZERO);
        let server = fixture(origin);
        assert!(matches!(
            pathsets(&server, "key".into(), None),
            Response::Error { code, .. } if code == "unavailable"
        ));
        service.join().unwrap();
    }

    #[test]
    fn an_unrouted_find_is_unavailable_not_an_empty_miss() {
        let (origin, service) = fake_service(404, Duration::ZERO);
        let server = fixture(origin);
        assert!(matches!(
            find(&server, "key".into(), Vec::new()),
            Response::Error { code, .. } if code == "unavailable"
        ));
        service.join().unwrap();
    }

    #[test]
    fn loopback_requests_bypass_inherited_proxies() {
        const MARKER: &str = "STOOP_PROXY_TEST_CHILD";
        if std::env::var_os(MARKER).is_some() {
            let (origin, service) = fake_service(204, Duration::ZERO);
            let server = fixture(origin);
            assert!(matches!(
                server.service.api(
                    "PUT",
                    "/v1/passes",
                    json!({}),
                    Instant::now() + CALL_TIMEOUT
                ),
                Ok((204, _))
            ));
            service.join().unwrap();
            return;
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "relay::tests::loopback_requests_bypass_inherited_proxies",
            ])
            .env(MARKER, "1")
            .env("http_proxy", "http://127.0.0.1:1")
            .env("ALL_PROXY", "http://127.0.0.1:1")
            .env("no_proxy", "")
            .env("NO_PROXY", "")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn malformed_pathset_reference_is_rejected() {
        let (origin, service) = fake_body(
            200,
            json!({"pathsets":[{"id":"ps-invalid","blob_hash":"0".repeat(64)}]}).to_string(),
        );
        let server = fixture(origin);
        assert!(
            matches!(pathsets(&server, "key".into(), None), Response::Error { code, .. } if code == "unavailable")
        );
        service.join().unwrap();
    }

    fn candidate_json(number: u64) -> Value {
        let hash = format!("{number:064x}");
        json!({
            "signature":format!("s-{hash}"), "proof_hash":hash,
            "origin":{"run_id":"42","run_attempt":1}, "contested_by":null,
            "pathset":{"id":format!("ps-{hash}"),"blob_hash":hash},
            "content":format!("c-{hash}")
        })
    }

    #[test]
    fn batch_service_honors_the_frame_budget_and_never_sends_after_expiry() {
        let start = Instant::now();
        assert_eq!(batch_deadline(start, 0), None);
        assert_eq!(
            batch_deadline(start, 300),
            Some(start + Duration::from_millis(300))
        );
        assert_eq!(batch_deadline(start, u64::MAX), Some(start + CALL_TIMEOUT));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = fixture(format!("http://{}", listener.local_addr().unwrap()));
        let queries = vec![pass::CandidateQuery {
            key: "k".into(),
            cursor: None,
            environment: None,
        }];
        assert_eq!(
            batch_candidates(&server, queries, start),
            failure("unavailable", "pass service unavailable")
        );
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn batch_service_checks_echoes_before_returning_any_rows() {
        let (queries, valid, invalid) = pass::tests::batch_cases();
        let (origin, service) = fake_body(200, valid.to_string());
        let response = batch_candidates(
            &fixture(origin),
            queries.clone(),
            Instant::now() + CALL_TIMEOUT,
        );
        service.join().unwrap();
        assert_eq!(
            serde_json::to_value(response).unwrap(),
            json!({"type":"batch_candidates","results":valid["results"]})
        );
        for (index, document) in invalid.into_iter().enumerate() {
            let (origin, service) = fake_body(200, document.to_string());
            assert_eq!(
                batch_candidates(
                    &fixture(origin),
                    queries.clone(),
                    Instant::now() + CALL_TIMEOUT
                ),
                failure("unavailable", "invalid service response"),
                "mutation {index}"
            );
            service.join().unwrap();
        }
    }

    #[test]
    fn batch_service_fallback_is_only_an_empty_404() {
        let queries = vec![pass::CandidateQuery {
            key: "k".into(),
            cursor: None,
            environment: None,
        }];
        for (status, body, code) in [
            (404, "", "unsupported"),
            (404, r#"{"refusal":"tenant"}"#, "unavailable"),
            (404, " ", "unavailable"),
            (404, "unknown", "unavailable"),
            (429, "", "rate_limited"),
            (429, ADMISSION, "admission_limited"),
            (
                429,
                r#"{"refusal":"admission","extra":true}"#,
                "rate_limited",
            ),
            (403, "", "unavailable"),
            (503, "", "unavailable"),
            (204, "", "unavailable"),
            (
                200,
                r#"{"results":[{"key":"wrong","key":"k","cursor":null,"refusal":"invalid"}]}"#,
                "unavailable",
            ),
        ] {
            let (origin, service) = fake_body(status, body.into());
            let response = batch_candidates(
                &fixture(origin),
                queries.clone(),
                Instant::now() + CALL_TIMEOUT,
            );
            assert!(matches!(&response, Response::Error { code: actual, .. } if actual == code));
            if code == "unsupported" {
                assert_eq!(response, failure("unsupported", pass::BATCH_UNSUPPORTED));
            }
            service.join().unwrap();
        }
        let server = fixture("http://127.0.0.1:1".into());
        assert!(
            matches!(batch_candidates(&server, Vec::new(), Instant::now() + CALL_TIMEOUT), Response::Error { code, .. } if code == "invalid")
        );
    }

    #[test]
    fn candidates_accept_empty_advancing_pages_and_refuse_denials() {
        let next = format!("s-{:064x}", 4);
        let (origin, service) =
            fake_body(200, json!({"candidates":[],"next_cursor":next}).to_string());
        let server = fixture(origin);
        assert_eq!(
            candidates(&server, "key".into(), None),
            Response::Candidates {
                candidates: Vec::new(),
                next_cursor: Some(next)
            }
        );
        service.join().unwrap();
        for (status, expected) in [
            (403, "unavailable"),
            (404, "unavailable"),
            (429, "rate_limited"),
            (500, "unavailable"),
        ] {
            let (origin, service) = fake_service(status, Duration::ZERO);
            let server = fixture(origin);
            assert!(matches!(
                candidates(&server, "key".into(), None),
                Response::Error { code, .. } if code == expected
            ));
            service.join().unwrap();
        }
        let server = fixture("http://127.0.0.1:1".into());
        assert!(matches!(
            candidates(&server, "key".into(), Some("bad".into())),
            Response::Error { code, .. } if code == "invalid"
        ));
    }

    #[test]
    fn candidates_preserve_independent_checkout_bindings_through_relay_frames() {
        let mut candidate = candidate_json(1);
        candidate["pr_checkout"] = json!({"sha":"a".repeat(40),"job_id":"1"});
        candidate["producers"] = json!([
            {"origin":{"run_id":"43","run_attempt":2},"proof_hash":"b".repeat(64),
             "pr_checkout":{"sha":"b".repeat(40),"job_id":"2"}},
            {"origin":{"run_id":"44","run_attempt":1},"proof_hash":"c".repeat(64)}
        ]);
        let (origin, service) = fake_body(
            200,
            json!({"candidates":[candidate.clone()],"next_cursor":null}).to_string(),
        );
        let server = fixture(origin);
        let response = candidates(&server, "key".into(), None);
        let mut frame = Vec::new();
        pass::write_frame(&mut frame, &response).unwrap();
        let decoded: Response = pass::read_frame(&mut frame.as_slice()).unwrap();
        assert_eq!(
            serde_json::to_value(decoded).unwrap(),
            json!({"type":"candidates","candidates":[candidate],"next_cursor":null})
        );
        service.join().unwrap();
    }

    #[test]
    fn candidates_reject_malformed_or_unordered_service_pages() {
        let mut missing_contest = candidate_json(2);
        missing_contest
            .as_object_mut()
            .unwrap()
            .remove("contested_by");
        let mut invalid_pathset = candidate_json(2);
        invalid_pathset["pathset"]["id"] = json!("ps-invalid");
        let mut invalid_content = candidate_json(2);
        invalid_content["content"] = json!("c-invalid");
        let mut invalid_origin = candidate_json(2);
        invalid_origin["origin"]["run_id"] = json!("0");
        let mut invalid_checkout = candidate_json(2);
        invalid_checkout["pr_checkout"] = json!({"sha":"a".repeat(40),"job_id":"01"});
        let mut invalid_producer_checkout = candidate_json(2);
        invalid_producer_checkout["producers"] = json!([
            {"origin":{"run_id":"43","run_attempt":1},"proof_hash":"b".repeat(64),
             "pr_checkout":{"sha":"A".repeat(40),"job_id":"1"}}
        ]);
        let previous = format!("s-{:064x}", 2);
        let invalid_pages = vec![
            (json!({"candidates":[]}), None),
            (json!({"candidates":[],"next_cursor":"bad"}), None),
            (
                json!({"candidates":[],"next_cursor":previous}),
                Some(previous.clone()),
            ),
            (
                json!({"candidates":[missing_contest],"next_cursor":null}),
                None,
            ),
            (
                json!({"candidates":[invalid_pathset],"next_cursor":null}),
                None,
            ),
            (
                json!({"candidates":[invalid_content],"next_cursor":null}),
                None,
            ),
            (
                json!({"candidates":[invalid_origin],"next_cursor":null}),
                None,
            ),
            (
                json!({"candidates":[invalid_checkout],"next_cursor":null}),
                None,
            ),
            (
                json!({"candidates":[invalid_producer_checkout],"next_cursor":null}),
                None,
            ),
            (
                json!({"candidates":[candidate_json(2),candidate_json(1)],"next_cursor":null}),
                None,
            ),
            (
                json!({"candidates":[candidate_json(2),candidate_json(2)],"next_cursor":null}),
                None,
            ),
            (
                json!({"candidates":[candidate_json(2)],"next_cursor":format!("s-{:064x}",1)}),
                None,
            ),
            (
                json!({"candidates":[candidate_json(2)],"next_cursor":null}),
                Some(previous),
            ),
            (
                json!({"candidates":(1..=17).map(candidate_json).collect::<Vec<_>>(),"next_cursor":null}),
                None,
            ),
        ];
        for (body, cursor) in invalid_pages {
            let (origin, service) = fake_body(200, body.to_string());
            let server = fixture(origin);
            assert!(
                matches!(candidates(&server, "key".into(), cursor), Response::Error { code, .. } if code == "unavailable"),
                "{body}"
            );
            service.join().unwrap();
        }
    }

    #[test]
    fn candidate_limit_reason_survives_service_error() {
        let (origin, service) = fake_body(503, "pass candidate limit exceeded\n".into());
        let server = fixture(origin);
        assert!(matches!(
            find(&server, "key".into(), Vec::new()),
            Response::Error { code, message }
                if code == "unavailable" && message == "pass candidate limit exceeded"
        ));
        service.join().unwrap();
    }

    #[test]
    fn find_rejects_probe_overflow_and_invalid_ids() {
        let server = fixture("http://127.0.0.1:1".into());
        let probe = pass::Probe {
            pathset: format!("ps-{}", "0".repeat(64)),
            content: format!("c-{}", "1".repeat(64)),
        };
        assert!(matches!(
            find(&server, "key".into(), vec![probe; 17]),
            Response::Error { message, .. } if message == "pass probe limit exceeded (16)"
        ));
        assert!(matches!(
            find(&server, "key".into(), vec![pass::Probe { pathset: "bad".into(), content: "bad".into() }]),
            Response::Error { code, .. } if code == "invalid"
        ));
    }

    #[test]
    fn malformed_find_candidate_is_rejected() {
        let (origin, service) = fake_body(
            200,
            json!({
                "passes": [{
                    "signature":"s-invalid",
                    "proof_hash":"0".repeat(64),
                    "origin":{"run_id":"42","run_attempt":1},
                    "contested_by":null
                }]
            })
            .to_string(),
        );
        let server = fixture(origin);
        assert!(
            matches!(find(&server, "key".into(), Vec::new()), Response::Error { code, .. } if code == "unavailable")
        );
        service.join().unwrap();
    }

    #[test]
    fn pathset_pages_preserve_empty_pages_and_opaque_cursors() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let cursor = format!("ps-{}", "1".repeat(64));
        let next = cursor.clone();
        let service = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for stage in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                requests.push(read_request(&mut stream));
                let body = if stage == 0 {
                    json!({"pathsets": [], "next_cursor": next}).to_string()
                } else {
                    json!({"pathsets": [{"id": format!("ps-{}", "2".repeat(64)), "blob_hash": "2".repeat(64)}]}).to_string()
                };
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
            requests
        });
        let server = fixture(origin);
        assert_eq!(
            pathsets(&server, "key".into(), None),
            Response::Pathsets {
                pathsets: Vec::new(),
                next_cursor: Some(cursor.clone())
            }
        );
        assert_eq!(
            pathsets(&server, "key".into(), Some(cursor.clone())),
            Response::Pathsets {
                pathsets: vec![PathsetRef {
                    id: format!("ps-{}", "2".repeat(64)),
                    blob_hash: "2".repeat(64)
                }],
                next_cursor: None,
            }
        );
        let requests = service.join().unwrap();
        assert!(String::from_utf8_lossy(&requests[1]).contains(&cursor));
        assert_eq!(
            pathsets(&server, "key".into(), None),
            Response::Pathsets {
                pathsets: Vec::new(),
                next_cursor: Some(cursor)
            }
        );
    }

    #[test]
    fn publication_needs_a_204_and_only_strict_admission_refusals_retry() {
        use pass::FailureReason::{Quota, Unavailable};
        for (status, body, reason) in [
            (429, "", Quota),
            (429, "admission", Quota),
            (429, "{}", Quota),
            (429, r#"["admission"]"#, Quota),
            (429, r#"{"refusal":"tenant"}"#, Quota),
            (429, r#"{"refusal":"admission","extra":true}"#, Quota),
            (429, r#"{"refusal":"tenant","refusal":"admission"}"#, Quota),
            (429, r#"{"refusal":"admission"}{}"#, Quota),
            (503, ADMISSION, Unavailable),
            (200, "{}", Unavailable),
            (202, "{}", Unavailable),
        ] {
            let (origin, service) = fake_body(status, body.into());
            let server = fixture(origin);
            assert_eq!(
                enqueue(&server, publication(&server, envelope(), Vec::new())),
                queued(&server)
            );
            let Response::Flushed { snapshot } = flush(&server, 5000) else {
                panic!("missing delivery counts");
            };
            service.join().unwrap();
            assert_eq!(
                (snapshot.published, snapshot.publish_failed, snapshot.failed),
                (0, 1, 1)
            );
            assert_eq!(snapshot.failure_reason, Some(reason));
            assert_eq!(
                snapshot.stages.publish,
                pass::StageCount {
                    retried: 0,
                    failed: 1
                }
            );
        }
    }

    #[test]
    fn publication_shares_three_retries_across_the_legacy_body_fallback() {
        for legacy in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let server = fixture(format!("http://{}", listener.local_addr().unwrap()));
            let mut responses = vec![(429, ADMISSION.to_owned()); 4];
            if legacy {
                responses.insert(2, (400, String::new()));
            }
            let service = scripted_service(listener, responses);
            let hash = envelope().proof_hash;
            server
                .blob_states
                .lock()
                .unwrap()
                .insert(hash.clone(), true);
            assert_eq!(
                enqueue(&server, publication(&server, envelope(), vec![hash])),
                queued(&server)
            );
            let Response::Flushed { snapshot } = flush(&server, 5000) else {
                panic!("missing delivery counts");
            };
            let requests = service.join().unwrap();
            assert_eq!(snapshot.failure_reason, Some(pass::FailureReason::Quota));
            assert_eq!((snapshot.published, snapshot.publish_failed), (0, 1));
            assert_eq!(
                snapshot.stages.publish,
                pass::StageCount {
                    retried: 3,
                    failed: 1
                }
            );
            assert_eq!(requests.len(), if legacy { 5 } else { 4 });
            assert_eq!(requests[0], requests[1]);
            assert_eq!(requests[0], requests[2]);
            assert!(request_body(&requests[0]).get("blobs").is_some());
            if legacy {
                assert_eq!(requests[3], requests[4]);
                assert!(request_body(&requests[3]).get("blobs").is_none());
            } else {
                assert_eq!(requests[0], requests[3]);
            }
        }
    }

    #[test]
    fn admission_retry_requires_randomness_and_time_for_the_next_request() {
        let progress = Progress::default();
        let mut policy = PublishBackpressure {
            progress: &progress,
            sequence: 1,
            deadline: Instant::now() + Duration::from_millis(2200),
            pause: &|| Some(Duration::from_millis(250)),
        };
        let mut stage = pass::StageCount::default();
        assert!(policy.retry(&mut stage).is_none());
        policy.deadline = Instant::now() + TRANSFER_TIMEOUT;
        policy.pause = &|| None;
        assert!(policy.retry(&mut stage).is_none());
        assert_eq!(stage.retried, 0);
        for _ in 0..32 {
            let pause = retry_pause().unwrap().as_millis();
            assert!((250..=1000).contains(&pause));
        }
    }

    fn wait_for_counts(server: &Server, ready: impl Fn(&Counts) -> bool) {
        let counts = server.progress.counts.lock().unwrap();
        let (counts, _) = server
            .progress
            .changed
            .wait_timeout_while(counts, Duration::from_secs(3), |counts| !ready(counts))
            .unwrap();
        assert!(ready(&counts));
    }

    fn veto() -> Work {
        let pass = envelope();
        Work::Contradict {
            key: pass.key,
            signature: pass.signature,
        }
    }

    #[test]
    fn veto_bypasses_admission_backoff_without_completing_an_earlier_flush() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (signal, paused) = mpsc::channel();
        let server = fixture_with_pause(
            format!("http://{}", listener.local_addr().unwrap()),
            move || {
                signal.send(()).unwrap();
                Some(Duration::from_secs(5))
            },
        );
        let service = scripted_service(
            listener,
            vec![(429, ADMISSION.into()), (204, String::new())],
        );
        enqueue(&server, publication(&server, envelope(), Vec::new()));
        paused.recv_timeout(Duration::from_secs(3)).unwrap();
        std::thread::scope(|threads| {
            let first = threads.spawn(|| flush(&server, 10_000));
            wait_for_counts(&server, |counts| counts.flush_until.len() == 1);
            assert_eq!(enqueue(&server, veto()), queued(&server));
            wait_for_counts(&server, |counts| counts.done.vetoes == 1);
            {
                let counts = server.progress.counts.lock().unwrap();
                assert_eq!(counts.done.ordinary, 0);
                assert_eq!(counts.pending(), 1);
                assert_eq!(counts.published, 0);
                assert!(!counts.done.covers(Delivered {
                    ordinary: 1,
                    vetoes: 0
                }));
            }
            // Interrupt the pending pause with a covering, shorter flush.
            let second = flush(&server, 1500);
            let first = first.join().unwrap();
            assert_eq!(first, second);
            let Response::Flushed { snapshot } = first else {
                panic!("missing delivery counts");
            };
            assert_eq!(
                (
                    snapshot.published,
                    snapshot.publish_failed,
                    snapshot.pending
                ),
                (0, 1, 0)
            );
            assert_eq!(
                snapshot.stages.publish,
                pass::StageCount {
                    retried: 0,
                    failed: 1
                }
            );
            assert_eq!(snapshot.stages.contradict, pass::StageCount::default());
        });
        let requests = service.join().unwrap();
        assert!(requests[0].starts_with(b"PUT /v1/passes "));
        assert!(requests[1].starts_with(b"POST /v1/contradictions "));
    }

    #[test]
    fn a_flush_waiting_on_a_notice_does_not_cut_off_a_later_retry() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = fixture(format!("http://{}", listener.local_addr().unwrap()));
        let pass = envelope();
        enqueue_use(&server, pass.key, pass.signature, pass.proof_hash);
        let (mut notice, _) = listener.accept().unwrap();
        assert!(read_request(&mut notice).starts_with(b"POST /v1/passes:use "));
        let service = scripted_service(
            listener,
            vec![(429, ADMISSION.into()), (204, String::new())],
        );
        std::thread::scope(|threads| {
            let short = threads.spawn(|| flush(&server, 1500));
            wait_for_counts(&server, |counts| counts.flush_until.len() == 1);
            enqueue(&server, publication(&server, envelope(), Vec::new()));
            wait_for_counts(&server, |counts| counts.done.ordinary == 1);
            reply(&mut notice, 204, "");
            short.join().unwrap();
        });
        let Response::Flushed { snapshot } = flush(&server, 3000) else {
            panic!("missing delivery counts");
        };
        assert_eq!((snapshot.published, snapshot.failed), (1, 0));
        assert_eq!(
            snapshot.stages.publish,
            pass::StageCount {
                retried: 1,
                failed: 0
            }
        );
        let requests = service.join().unwrap();
        assert_eq!(requests[0], requests[1]);
    }

    #[test]
    fn a_full_ordinary_queue_reserves_capacity_for_a_veto() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut server = fixture(format!("http://{}", listener.local_addr().unwrap()));
        // Leave consumers parked so the test measures admission, not scheduling.
        let (ordinary, _ordinary_rx) = mpsc::sync_channel(QUEUE_LIMIT);
        let (vetoes, _veto_rx) = mpsc::sync_channel(QUEUE_LIMIT);
        server.queue = ordinary;
        server.vetoes = vetoes;
        for _ in 0..QUEUE_LIMIT {
            assert_eq!(
                enqueue(&server, publication(&server, envelope(), Vec::new())),
                queued(&server)
            );
        }
        assert!(matches!(
            enqueue(&server, publication(&server, envelope(), Vec::new())),
            Response::Error { .. }
        ));
        assert_eq!(enqueue(&server, veto()), queued(&server));
        assert!(matches!(enqueue(&server, veto()), Response::Error { .. }));
        let counts = server.progress.counts.lock().unwrap();
        assert_eq!(counts.pending(), QUEUE_LIMIT as u64 + 1);
        assert_eq!(counts.publish_queued, QUEUE_LIMIT as u64);
    }

    #[test]
    fn credential_failures_count_once_per_attempted_stage_including_a_refused_retry() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = fixture(format!("http://{}", listener.local_addr().unwrap()));
        enqueue(&server, publication(&server, envelope(), Vec::new()));
        let (mut first, _) = listener.accept().unwrap();
        assert!(read_request(&mut first).starts_with(b"PUT /v1/passes "));
        // The fixture's invalid credential URL fails local validation. Neither
        // the retry nor subsequent operations should make another HTTP call.
        *server.service.token.lock().unwrap() = None;
        reply(&mut first, 429, ADMISSION);
        let hash = blake3::hash(b"x").to_hex().to_string();
        assert_eq!(
            blob_put(&server, 1, hash, 0, 1, &pass::encode_chunk(b"x")),
            Response::Ok
        );
        assert_eq!(enqueue(&server, veto()), queued(&server));
        let Response::Flushed { snapshot } = flush(&server, 5000) else {
            panic!("missing delivery counts");
        };
        assert_eq!(
            (snapshot.published, snapshot.publish_failed, snapshot.failed),
            (0, 1, 3)
        );
        assert_eq!(
            snapshot.failure_reason,
            Some(pass::FailureReason::Unavailable)
        );
        assert_eq!(
            snapshot.stages.publish,
            pass::StageCount {
                retried: 1,
                failed: 1
            }
        );
        let failed = pass::StageCount {
            retried: 0,
            failed: 1,
        };
        assert_eq!(snapshot.stages.missing, failed);
        assert_eq!(snapshot.stages.contradict, failed);
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn earliest_active_flush_blocks_retry_without_holding_up_the_worker() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = fixture(format!("http://{}", listener.local_addr().unwrap()));
        enqueue(&server, publication(&server, envelope(), Vec::new()));
        let (mut request, _) = listener.accept().unwrap();
        assert!(read_request(&mut request).starts_with(b"PUT /v1/passes "));
        std::thread::scope(|threads| {
            let long = threads.spawn(|| flush(&server, 10_000));
            let short = threads.spawn(|| flush(&server, 1500));
            let counts = server.progress.counts.lock().unwrap();
            let (counts, timeout) = server
                .progress
                .changed
                .wait_timeout_while(counts, Duration::from_secs(2), |counts| {
                    counts.flush_until.len() < 2
                })
                .unwrap();
            assert!(!timeout.timed_out());
            drop(counts);
            reply(&mut request, 429, ADMISSION);
            for worker in [long, short] {
                let Response::Flushed { snapshot } = worker.join().unwrap() else {
                    panic!("missing delivery counts");
                };
                assert_eq!(snapshot.failure_reason, Some(pass::FailureReason::Quota));
                assert_eq!(
                    snapshot.stages.publish,
                    pass::StageCount {
                        retried: 0,
                        failed: 1
                    }
                );
            }
        });
        assert!(server
            .progress
            .counts
            .lock()
            .unwrap()
            .flush_until
            .is_empty());
    }

    #[test]
    fn a_transport_failure_cannot_replay_an_ambiguous_publication() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = fixture(format!("http://{}", listener.local_addr().unwrap()));
        enqueue(&server, publication(&server, envelope(), Vec::new()));
        let (mut request, _) = listener.accept().unwrap();
        assert!(read_request(&mut request).starts_with(b"PUT /v1/passes "));
        drop(request);
        let Response::Flushed { snapshot } = flush(&server, 3000) else {
            panic!("missing delivery counts");
        };
        assert_eq!((snapshot.published, snapshot.publish_failed), (0, 1));
        assert_eq!(
            snapshot.stages.publish,
            pass::StageCount {
                retried: 0,
                failed: 1
            }
        );
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn retry_applies_to_contradictions_but_never_to_notices() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let unexpected = listener.try_clone().unwrap();
        let server = fixture(format!("http://{}", listener.local_addr().unwrap()));
        let service = scripted_service(
            listener,
            vec![
                (429, ADMISSION.into()),
                (204, String::new()),
                (429, ADMISSION.into()),
            ],
        );
        let pass = envelope();
        enqueue(
            &server,
            Work::Contradict {
                key: pass.key.clone(),
                signature: pass.signature.clone(),
            },
        );
        let Response::Flushed { snapshot } = flush(&server, 5000) else {
            panic!("missing delivery counts");
        };
        assert_eq!(
            snapshot.stages.contradict,
            pass::StageCount {
                retried: 1,
                failed: 0
            }
        );
        enqueue_use(&server, pass.key, pass.signature, pass.proof_hash);
        assert_eq!(flush(&server, 5000), Response::Flushed { snapshot });
        let requests = service.join().unwrap();
        assert_eq!(requests[0], requests[1]);
        assert!(requests[0].starts_with(b"POST /v1/contradictions "));
        assert!(requests[2].starts_with(b"POST /v1/passes:use "));
        unexpected.set_nonblocking(true).unwrap();
        assert_eq!(
            unexpected.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn a_signed_put_is_not_replayed_even_with_an_admission_body() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let unexpected = listener.try_clone().unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let missing = json!({
            "exists": false, "url":format!("{origin}/signed-upload"),
            "headers":{"Content-Length":"1","x-goog-if-generation-match":"0"}
        });
        let service = scripted_service(
            listener,
            vec![(200, missing.to_string()), (429, ADMISSION.into())],
        );
        let server = fixture(origin);
        let hash = blake3::hash(b"x").to_hex().to_string();
        assert_eq!(
            blob_put(&server, 1, hash, 0, 1, &pass::encode_chunk(b"x")),
            Response::Ok
        );
        let Response::Flushed { snapshot } = flush(&server, 5000) else {
            panic!("missing delivery counts");
        };
        assert_eq!(snapshot.failure_reason, Some(pass::FailureReason::Quota));
        assert_eq!(
            snapshot.stages.upload,
            pass::StageCount {
                retried: 0,
                failed: 1
            }
        );
        let requests = service.join().unwrap();
        assert!(requests[1].starts_with(b"PUT /signed-upload "));
        unexpected.set_nonblocking(true).unwrap();
        assert_eq!(
            unexpected.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn blob_finalizes_before_its_pass_is_published() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let upload_url = format!("{origin}/signed-upload");
        let payload = b"output bytes";
        let hash = blake3::hash(payload).to_hex().to_string();
        let missing = json!({
            "exists": false,
            "url": upload_url,
            "headers": {
                "Content-Length": payload.len().to_string(),
                "x-goog-if-generation-match": "0"
            }
        });
        let service = scripted_service(
            listener,
            vec![
                (429, ADMISSION.into()),
                (200, missing.to_string()),
                (200, String::new()),
                (429, ADMISSION.into()),
                (204, String::new()),
                (429, ADMISSION.into()),
                (204, String::new()),
            ],
        );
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
        server
            .blob_states
            .lock()
            .unwrap()
            .insert(hash.clone(), false);
        assert_eq!(
            enqueue(
                &server,
                Work::Blob {
                    hash: hash.clone(),
                    size: payload.len() as u64,
                    file: Arc::new(StoredBlob {
                        file,
                        len: payload.len() as u64,
                        _lease: reserve_blob(&server, payload.len() as u64).unwrap(),
                    })
                }
            ),
            queued(&server)
        );
        let mut proof = envelope();
        proof.proof_hash = hash.clone();
        assert_eq!(
            enqueue(&server, publication(&server, proof, vec![hash])),
            queued(&server)
        );
        let mut expected = flushed(&server, 1, 1, 0, 0, 0);
        if let Response::Flushed { snapshot } = &mut expected {
            snapshot.stages.missing.retried = 1;
            snapshot.stages.finalize.retried = 1;
            snapshot.stages.publish.retried = 1;
        }
        assert_eq!(flush(&server, 5000), expected);
        let requests = service.join().unwrap();
        for index in [0, 3, 5] {
            assert_eq!(requests[index], requests[index + 1]);
        }
        assert!(requests[0].starts_with(b"POST /v1/blobs:missing "));
        assert!(requests[2].starts_with(b"PUT /signed-upload "));
        assert!(requests[2].ends_with(payload));
        assert!(!String::from_utf8_lossy(&requests[2])
            .to_ascii_lowercase()
            .contains("authorization:"));
        assert!(requests[3].starts_with(b"POST /v1/blobs:finalize "));
        assert!(requests[5].starts_with(b"PUT /v1/passes "));
        assert_eq!(
            request_body(&requests[5])["blobs"],
            json!([blake3::hash(payload).to_hex().as_str()])
        );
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
        server
            .blob_states
            .lock()
            .unwrap()
            .insert("0".repeat(64), false);
        assert_eq!(
            enqueue(
                &server,
                Work::Blob {
                    hash: "0".repeat(64),
                    size: 0,
                    file: Arc::new(StoredBlob {
                        file,
                        len: 0,
                        _lease: reserve_blob(&server, 0).unwrap(),
                    })
                }
            ),
            queued(&server)
        );
        assert_eq!(
            enqueue(
                &server,
                publication(&server, envelope(), vec!["0".repeat(64)])
            ),
            queued(&server)
        );
        assert_eq!(
            enqueue(&server, publication(&server, envelope(), Vec::new())),
            queued(&server)
        );
        let mut expected = flushed(&server, 2, 1, 1, 2, 0);
        if let Response::Flushed { snapshot } = &mut expected {
            snapshot.stages.missing.failed = 1;
        }
        assert_eq!(flush(&server, 3000), expected);
        let requests = service.join().unwrap();
        assert!(requests[0].starts_with(b"POST /v1/blobs:missing "));
        assert!(requests[1].starts_with(b"PUT /v1/passes "));
    }

    #[test]
    fn async_blob_cap_failures_are_named_in_flush() {
        for (status, expected) in [
            (413, pass::FailureReason::TooLarge),
            (429, pass::FailureReason::Quota),
        ] {
            let (origin, service) = fake_service(status, Duration::ZERO);
            let server = fixture(origin);
            let file = File::open(std::env::temp_dir()).unwrap();
            server
                .blob_states
                .lock()
                .unwrap()
                .insert("0".repeat(64), false);
            assert_eq!(
                enqueue(
                    &server,
                    Work::Blob {
                        hash: "0".repeat(64),
                        size: 0,
                        file: Arc::new(StoredBlob {
                            file,
                            len: 0,
                            _lease: reserve_blob(&server, 0).unwrap()
                        }),
                    }
                ),
                queued(&server)
            );
            let Response::Flushed { snapshot } = flush(&server, 3000) else {
                panic!("expected a flush snapshot");
            };
            assert_eq!(snapshot.failed, 1);
            assert_eq!(
                snapshot.stages.missing,
                pass::StageCount {
                    retried: 0,
                    failed: 1
                }
            );
            assert_eq!(snapshot.failure_reason, Some(expected));
            service.join().unwrap();
        }
    }

    #[test]
    fn signed_upload_requires_exact_size_and_create_only_precondition() {
        let headers = vec![
            ("Content-Length".into(), "7".into()),
            ("x-goog-if-generation-match".into(), "0".into()),
        ];
        assert!(valid_upload_headers(&headers, 7));
        assert!(!valid_upload_headers(&headers, 8));
        assert!(!valid_upload_headers(&headers[..1], 7));
        let mut duplicate = headers;
        duplicate.push(("content-length".into(), "7".into()));
        assert!(!valid_upload_headers(&duplicate, 7));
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

    #[test]
    fn managed_origin_is_exact_and_canonical() {
        assert!(managed_origin(
            "https://stoop-passes-123.us-central1.run.app"
        ));
        for url in [
            "https://stoop-passes-.us-central1.run.app",
            "https://stoop-passes-0.us-central1.run.app",
            "https://stoop-passes-0123.us-central1.run.app",
            "https://STOOP-passes-123.us-central1.run.app",
            "https://stoop-passes-123.us-central1.run.app/",
            "https://stoop-passes-123.us-central1.run.app:443",
            "https://stoop-passes-123.us-central1.run.app.example.org",
        ] {
            assert!(!managed_origin(url), "{url}");
        }
    }

    #[test]
    fn source_build_recognizes_only_the_operated_cloud_run_host() {
        let operations = include_str!("../collector/OPERATIONS.md");
        let number = operations
            .lines()
            .find(|line| line.contains(" passes-print "))
            .and_then(|line| line.split_whitespace().nth(3))
            .expect("operations names the operated project number");
        let host = format!("stoop-passes-{number}.us-central1.run.app");
        assert!(operated_host(&format!("https://{host}")));
        assert!(operated_host(&format!(
            "https://{}.:443",
            host.to_ascii_uppercase()
        )));
        assert_eq!(
            checked_origin(&format!("https://{host}")),
            Err(HOSTED_REFUSAL.into())
        );
        let another = "https://stoop-passes-123.us-central1.run.app";
        if option_env!("STOOP_MANAGED_PASSES_ORIGIN") != Some(another) {
            assert_eq!(checked_origin(another), Ok(another));
        }
    }

    #[test]
    fn the_relay_refuses_stoop_hosted_origins_before_anything_starts() {
        for hosted in ["https://metrics.stoop.build", "https://stoop.build:443"] {
            assert_eq!(
                checked_origin(hosted),
                Err(HOSTED_REFUSAL.to_string()),
                "{hosted}"
            );
        }
        assert_eq!(
            checked_origin("https://passes.example.org"),
            Ok("https://passes.example.org")
        );
        assert_eq!(
            checked_origin("https://stoop.build.example.com"),
            Ok("https://stoop.build.example.com")
        );
        assert_eq!(
            checked_origin("https://passes.example.org/path"),
            Err("invalid service origin".to_string())
        );
    }
}

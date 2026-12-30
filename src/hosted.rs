//! Shared passes without setup: which CI job this is, whether it may share, the token that
//! proves it, and the per-job relay `stoop run` and `stoop sh` start by themselves.
//!
//! Sharing here never changes a command's exit status. A job that cannot share says why once
//! and records locally, as if sharing were off.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::{mpsc, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::run::{env_flag, env_str};

/// The audience of a job token for the hosted pass service. It is a name and needs no DNS.
pub(crate) const PASS_AUDIENCE: &str = "https://passes.stoop.build";
/// The audience of a job token sent with a job report.
pub(crate) const REPORT_AUDIENCE: &str = "https://reports.stoop.build/v1/jobs";
/// How long a relay stoop started stays up with no `stoop` running in the job.
const IDLE: Duration = Duration::from_secs(300);
/// How long `stoop run` waits for the passes it queued.
const FLUSH: Duration = Duration::from_secs(30);
const TOKEN_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Provider {
    GitHub,
    GitLab,
    CircleCi,
    Buildkite,
    Bitbucket,
}

/// The CI provider whose job identity the hosted service accepts.
pub(crate) fn provider() -> Option<Provider> {
    [
        ("GITHUB_ACTIONS", Provider::GitHub),
        ("GITLAB_CI", Provider::GitLab),
        ("CIRCLECI", Provider::CircleCi),
        ("BUILDKITE", Provider::Buildkite),
        ("BITBUCKET_BUILD_NUMBER", Provider::Bitbucket),
    ]
    .into_iter()
    .find(|(marker, _)| env_flag(marker))
    .map(|(_, provider)| provider)
}

/// The directory every step of this job agrees on, so a later step finds the relay an
/// earlier one started: `RUNNER_TEMP`, then `STOOP_JOB_TEMP`, then one named for the job.
pub(crate) fn job_temp() -> Option<PathBuf> {
    let given = ["RUNNER_TEMP", "STOOP_JOB_TEMP"]
        .into_iter()
        .filter_map(std::env::var_os)
        .find(|value| !value.is_empty());
    if let Some(given) = given {
        return Some(given.into());
    }
    if let Some(directory) = SIGNED_IN.get() {
        return Some(directory.clone());
    }
    let (provider, host, job) = match provider()? {
        // GitHub always sets `RUNNER_TEMP`.
        Provider::GitHub => return None,
        Provider::GitLab => (
            "gitlab",
            env_str("CI_SERVER_HOST").or_else(|| env_str("CI_SERVER_URL"))?,
            env_str("CI_JOB_ID")?,
        ),
        Provider::CircleCi => (
            "circleci",
            "circleci.com".into(),
            env_str("CIRCLE_WORKFLOW_JOB_ID")?,
        ),
        Provider::Buildkite => (
            "buildkite",
            "buildkite.com".into(),
            env_str("BUILDKITE_JOB_ID")?,
        ),
        Provider::Bitbucket => (
            "bitbucket",
            "bitbucket.org".into(),
            env_str("BITBUCKET_STEP_UUID")?,
        ),
    };
    private_directory(&[provider, &host, &job])
}

/// The job directory of a run that no CI system names: its repository, token
/// and key, so runs share one relay only while all three match.
static SIGNED_IN: OnceLock<PathBuf> = OnceLock::new();

/// The job directory of a signed-in run, which its relay must be told.
pub(crate) fn signed_in() -> Option<&'static Path> {
    SIGNED_IN.get().map(PathBuf::as_path)
}

fn signed_in_directory(credential: &crate::login::Credential) {
    let key = crate::run::secret_key_value().unwrap_or_default();
    let fields = [
        "stoop-token",
        credential.repository.as_deref().unwrap_or_default(),
        &credential.token,
        &key.to_string_lossy(),
    ];
    if let Some(directory) = private_directory(&fields) {
        let _ = SIGNED_IN.set(directory);
    }
}

/// A directory under `TMPDIR` for this user and these fields.
fn private_directory(fields: &[&str]) -> Option<PathBuf> {
    let mut hash = blake3::Hasher::new();
    for field in fields {
        hash.update(&(field.len() as u64).to_le_bytes());
        hash.update(field.as_bytes());
    }
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let root = std::env::var_os("TMPDIR")
        .filter(|value| !value.is_empty())
        .map_or_else(|| PathBuf::from("/tmp"), PathBuf::from);
    let directory = std::path::absolute(root)
        .ok()?
        .join(format!("stoop-{uid}-{}", &hash.finalize().to_hex()[..16]));
    // An existing entry is checked for its type and owner when the job state is opened.
    match std::fs::DirBuilder::new().mode(0o700).create(&directory) {
        Ok(()) => Some(directory),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Some(directory),
        Err(_) => None,
    }
}

/// Events the repository's own people start, so their passes count.
const WRITER_EVENTS: [&str; 10] = [
    "push",
    "merge_group",
    "workflow_dispatch",
    "repository_dispatch",
    "schedule",
    "release",
    "create",
    "delete",
    "deployment",
    "deployment_status",
];

/// Why this job's code is not the project's own, which keeps it from the shared service.
///
/// `automatic` is the relay stoop starts by itself. It also refuses the GitHub events an
/// outsider can start with the repository's secrets; an explicit `stoop relay start` may
/// still read from them, and the service refuses their writes.
pub(crate) fn untrusted(provider: Provider, automatic: bool) -> Option<&'static str> {
    const FORK: &str = "this job runs a fork's code";
    let fork = match provider {
        Provider::GitHub => {
            let id = env_str("GITHUB_REPOSITORY_ID")
                .filter(|id| !id.starts_with('0') && id.bytes().all(|byte| byte.is_ascii_digit()));
            let event = env_str("GITHUB_EVENT_NAME").unwrap_or_default();
            if matches!(
                event.as_str(),
                "pull_request" | "pull_request_review" | "pull_request_review_comment"
            ) {
                id.is_none() || pull_request_head() != id
            } else if automatic && (id.is_none() || !WRITER_EVENTS.contains(&event.as_str())) {
                return Some("this GitHub event can be started from outside the repository");
            } else {
                false
            }
        }
        Provider::GitLab => env_str("CI_MERGE_REQUEST_SOURCE_PROJECT_ID")
            .is_some_and(|source| Some(source) != env_str("CI_PROJECT_ID")),
        Provider::CircleCi => {
            env_str("CIRCLE_PR_REPONAME").is_some() || env_str("CIRCLE_PR_USERNAME").is_some()
        }
        // Buildkite names a fork's branch `owner:branch`.
        Provider::Buildkite => {
            env_str("BUILDKITE_BRANCH").is_some_and(|branch| branch.contains(':'))
                || env_str("BUILDKITE_PULL_REQUEST_REPO").is_some_and(|head| {
                    env_str("BUILDKITE_REPO")
                        .is_none_or(|base| repository_path(&head) != repository_path(&base))
                })
        }
        // A pull request from a fork runs no pipeline in the repository it targets, and a
        // fork's own pipelines carry the fork's repository ID:
        // https://support.atlassian.com/bitbucket-cloud/docs/pipeline-start-conditions/
        Provider::Bitbucket => false,
    };
    fork.then_some(FORK)
}

/// The numeric ID of the repository a pull request's head is in, from the event payload.
fn pull_request_head() -> Option<String> {
    let path = std::env::var_os("GITHUB_EVENT_PATH")?;
    let payload: serde_json::Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    payload
        .pointer("/pull_request/head/repo/id")?
        .as_u64()
        .map(|id| id.to_string())
}

/// `host/owner/name` of a git remote, so two spellings of one repository compare equal. It
/// drops the scheme and any user or password, which makes it safe to send to the service.
pub(crate) fn repository_path(remote: &str) -> String {
    let remote = remote.trim();
    let (authority, path) = match remote.split_once("://") {
        Some((_, rest)) => rest.split_once('/').unwrap_or((rest, "")),
        None => remote.split_once(':').unwrap_or(("", remote)),
    };
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host)
        .to_ascii_lowercase();
    let path = path.trim_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    format!("{host}/{path}")
}

/// The provider command that mints a job token for one audience.
#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct CliMint {
    program: PathBuf,
    args: Vec<String>,
    /// Job credentials the command needs, kept out of the relay's own environment.
    env: Vec<(String, String)>,
}

/// Job credentials a relay must not hold in its environment.
pub(crate) const JOB_CREDENTIALS: [&str; 7] = [
    "BITBUCKET_STEP_OIDC_TOKEN",
    "BUILDKITE_AGENT_ACCESS_TOKEN",
    "CIRCLE_OIDC_TOKEN",
    "CIRCLE_OIDC_TOKEN_V2",
    "CI_JOB_TOKEN",
    "CI_JOB_JWT",
    "CI_JOB_JWT_V2",
];

/// `None` for a provider that has no token command.
pub(crate) fn cli_mint(provider: Provider, audience: &str) -> Option<Result<CliMint, String>> {
    let (name, args): (&str, &[&str]) = match provider {
        Provider::CircleCi => (
            "circleci",
            &["run", "oidc", "get", "--v2", "--root-issuer", "--aud"],
        ),
        Provider::Buildkite => ("buildkite-agent", &["oidc", "request-token", "--audience"]),
        Provider::GitHub | Provider::GitLab | Provider::Bitbucket => return None,
    };
    let Some(program) = find_program(name) else {
        return Some(Err(format!(
            "`{name}` is not on PATH, so this job has no identity token"
        )));
    };
    Some(Ok(CliMint {
        program,
        args: args
            .iter()
            .chain([&audience])
            .map(|arg| (*arg).to_owned())
            .collect(),
        env: JOB_CREDENTIALS
            .into_iter()
            .filter_map(|name| Some((name.to_owned(), std::env::var(name).ok()?)))
            .collect(),
    }))
}

/// The first executable of this name on `PATH`, as an absolute path.
pub(crate) fn find_program(name: &str) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    std::env::split_paths(&std::env::var_os("PATH")?).find_map(|directory| {
        let path = directory.join(name);
        // Keep the name the program was found under: a multi-call binary reads it.
        let path = std::path::absolute(path).ok()?;
        std::fs::metadata(&path)
            .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
            .then_some(path)
    })
}

/// Whether the job has a sealing key of its own. An unset secret is often an empty variable.
pub(crate) fn has_key() -> bool {
    crate::run::secret_key_value()
        .is_some_and(|key| key.to_str().is_none_or(|key| !key.trim().is_empty()))
}

const KEYLESS: &str = "keyless";

/// Remember that `relay start` started nothing for a job with no key.
pub(crate) fn mark_keyless() {
    if let Ok(state) = crate::journal::JobState::open() {
        let _ = private_file()
            .create(true)
            .truncate(false)
            .open(state.directory_path().join(KEYLESS));
    }
}

pub(crate) fn is_keyless(directory: &Path) -> bool {
    directory.join(KEYLESS).exists()
}

/// Whether a job token names the hosted pass or report service as its audience, which makes it
/// theirs alone.
pub(crate) fn for_stoop(token: &str) -> bool {
    names_audience(token, |audience| {
        let audience = audience.trim_end_matches('/');
        audience == PASS_AUDIENCE || audience == REPORT_AUDIENCE
    })
}

/// Whether a job token's audience, or one of them, satisfies `wanted`.
fn names_audience(token: &str, wanted: impl Fn(&str) -> bool) -> bool {
    let Some(claims) = token
        .split('.')
        .nth(1)
        .and_then(|payload| crate::attest::b64url(payload).ok())
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
    else {
        return false;
    };
    let named = |value: &serde_json::Value| value.as_str().is_some_and(&wanted);
    claims
        .get("aud")
        .is_some_and(|aud| named(aud) || aud.as_array().is_some_and(|all| all.iter().any(named)))
}

/// The token Bitbucket gave this step, if the step addressed it to `audience`. One
/// addressed elsewhere is never sent.
fn bitbucket_token(audience: &str) -> Result<String, String> {
    let token = env_str("BITBUCKET_STEP_OIDC_TOKEN")
        .filter(|token| valid_token(token))
        .ok_or("BITBUCKET_STEP_OIDC_TOKEN is not set; the step needs `oidc`")?;
    if !names_audience(&token, |named| named == audience) {
        return Err(format!("add {audience} to the step's `oidc` audiences"));
    }
    Ok(token)
}

/// Whether a value has the shape of a compact JWT that fits in a header.
pub(crate) fn valid_token(value: &str) -> bool {
    value.len() <= 8192
        && value.split('.').count() == 3
        && value.split('.').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

impl CliMint {
    /// Errors never include what the command printed, which may be a token.
    pub(crate) fn mint(&self, deadline: Instant) -> Result<String, String> {
        let mut child = Command::new(&self.program)
            .args(&self.args)
            .envs(self.env.iter().map(|(name, value)| (name, value)))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            // Its own group, so the deadline also ends whatever it started.
            .process_group(0)
            .spawn()
            .map_err(|_| "cannot run the identity token command")?;
        let output = child
            .stdout
            .take()
            .ok_or("cannot read the identity token")?;
        let (sender, receiver) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let read = output.take(16 * 1024).read_to_end(&mut bytes);
            let _ = sender.send(read.map(|_| bytes));
        });
        let bytes = receiver.recv_timeout(deadline.saturating_duration_since(Instant::now()));
        // Closing stdout is not exiting: the same deadline covers both.
        let status = loop {
            if bytes.is_err() {
                break None;
            }
            match child.try_wait() {
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Ok(status) => break status,
                Err(_) => break None,
            }
        };
        let Some(status) = status else {
            // SAFETY: the child leads its group and is not yet reaped, so the id is still its.
            unsafe { libc::killpg(child.id() as libc::pid_t, libc::SIGKILL) };
            let _ = child.wait();
            return Err("the identity token command did not answer in time".into());
        };
        let bytes = bytes
            .map_err(|_| "the identity token command did not answer in time")?
            .map_err(|_| "cannot read the identity token")?;
        let token = String::from_utf8(bytes).map_err(|_| "invalid identity token")?;
        let token = token.trim();
        if !status.success() || !valid_token(token) {
            return Err("the identity token command returned no token".into());
        }
        Ok(token.to_owned())
    }
}

/// This job's identity token for `audience`. GitHub, CircleCI and Buildkite mint it; GitLab
/// declares its tokens in the pipeline file, so each audience has its own variable. A
/// Bitbucket step has one token, addressed to every audience the step declares.
pub(crate) fn job_token(audience: &str) -> Result<String, String> {
    let provider = provider().ok_or("this is not a supported CI job")?;
    let deadline = Instant::now() + TOKEN_TIMEOUT;
    match provider {
        Provider::GitHub => {
            let credentials = crate::metrics::send::credentials()
                .ok_or("grant the job `id-token: write` permission")?;
            crate::metrics::send::token(&credentials, audience, deadline)
                .map_err(|_| "cannot get an identity token from GitHub".into())
        }
        Provider::GitLab => {
            let (name, value) = if audience == REPORT_AUDIENCE {
                ("STOOP_REPORT_TOKEN", crate::run::report_token_value())
            } else {
                ("STOOP_PASS_TOKEN", crate::run::pass_token_value())
            };
            value
                .and_then(|value| value.into_string().ok())
                .filter(|value| valid_token(value))
                .ok_or_else(|| format!("{name} is not set; extend .stoop from the GitLab template"))
        }
        Provider::CircleCi | Provider::Buildkite => cli_mint(provider, audience)
            .ok_or("this provider has no token command")??
            .mint(deadline),
        Provider::Bitbucket => bitbucket_token(audience),
    }
}

struct Attached {
    socket: PathBuf,
    directory: PathBuf,
    /// A customer-run service, or `None` for the hosted one.
    url: Option<String>,
    may_start: bool,
    /// Held until this process ends: the relay stays up while any job holds one.
    _lease: File,
}

/// Set by a command that runs checks: whether it may start a relay, and whether it is quiet.
static SESSION: OnceLock<(bool, bool)> = OnceLock::new();
static ATTACHED: OnceLock<Option<Attached>> = OnceLock::new();

/// Let this process share passes. Nothing happens until a pass is looked up or published.
/// `start` is false for a command that only reads a relay the job already has.
pub(crate) fn begin(start: bool, quiet: bool) {
    let _ = SESSION.set((start, quiet));
    let _ = crate::pass::ATTACHED_RELAY.set(socket);
}

/// The socket of the job's relay when stoop shares on its own. It starts the relay the
/// first time, and again if the relay has gone by the time a pass is published.
fn socket() -> Option<PathBuf> {
    if crate::pass::SHARING_DROPPED.load(Ordering::Acquire) {
        return None;
    }
    let &(start, quiet) = SESSION.get()?;
    let attached = ATTACHED.get_or_init(|| attach(start, quiet)).as_ref()?;
    if !connectable(&attached.socket) {
        if !attached.may_start {
            return None;
        }
        if let Err(reason) = start_relay(&attached.directory, attached.url.as_deref()) {
            drop_sharing(&reason);
            return None;
        }
    }
    Some(attached.socket.clone())
}

/// Whether this process shares through a relay it attached to by itself.
pub(crate) fn attached() -> bool {
    !crate::pass::SHARING_DROPPED.load(Ordering::Acquire) && matches!(ATTACHED.get(), Some(Some(_)))
}

/// Whether sharing through this process's relay is extra, so losing it never costs the local
/// record: stoop attached it itself, or the Action set it up and waits for it in its post step.
pub(crate) fn optional() -> bool {
    !crate::pass::SHARING_DROPPED.load(Ordering::Acquire)
        && (attached() || env_flag("STOOP_PASS_FINALIZER"))
}

/// Whether the attached relay seals what it stores.
pub(crate) fn sealed() -> bool {
    attached() && matches!(ATTACHED.get(), Some(Some(Attached { url: None, .. })))
}

/// Stop sharing for the rest of this process: the command runs as if sharing were off.
pub(crate) fn drop_sharing(reason: &str) {
    crate::pass::SHARING_DROPPED.store(true, Ordering::Release);
    let quiet = SESSION.get().is_some_and(|session| session.1);
    let directory = match ATTACHED.get() {
        Some(Some(attached)) => Some(attached.directory.as_path()),
        _ => None,
    };
    say_once(directory, reason, quiet);
}

/// After a command: wait for the passes it queued, then send the job report if one was asked
/// for. A report needs no relay and no key.
pub(crate) fn finish() {
    flush_passes();
    crate::metrics::history::publish(SESSION.get().is_some_and(|session| session.1));
}

/// The Action sets `STOOP_PASS_FINALIZER` and waits in its post step instead.
fn flush_passes() {
    if !attached() || env_flag("STOOP_PASS_FINALIZER") {
        return;
    }
    let Some(Some(relay)) = ATTACHED.get() else {
        return;
    };
    let quiet = SESSION.get().is_some_and(|session| session.1);
    let Some(snapshot) = crate::relay::flush_at(&relay.socket, FLUSH) else {
        return;
    };
    crate::ledger::append_relay_flush(&snapshot);
    if quiet {
        return;
    }
    if snapshot.publish_failed > 0 {
        eprintln!(
            "stoop: {} passes not shared{}",
            snapshot.publish_failed,
            snapshot
                .failure_reason
                .map_or_else(String::new, |reason| format!(
                    "; a delivery reported: {}",
                    reason.message()
                ))
        );
    } else if snapshot.pending > 0 {
        eprintln!("stoop: passes are still being shared");
    }
}

fn attach(may_start: bool, quiet: bool) -> Option<Attached> {
    // `on` names its own socket. Any other value turns sharing off.
    if std::env::var_os("STOOP_PASS_MODE").is_some_and(|mode| !mode.is_empty()) {
        return None;
    }
    if env_flag("STOOP_OFF") {
        return None;
    }
    let url = env_str("STOOP_PASS_URL");
    let provider = provider();
    // A customer's own service takes no Stoop sign-in.
    let signed = match url {
        Some(_) => None,
        None => crate::login::credential(),
    };
    if url.is_none() && provider.is_none() && signed.is_none() {
        return None;
    }
    let credential = match signed.map(Result::as_ref) {
        Some(Ok(credential)) => Some(credential),
        Some(Err(reason)) => {
            say_once(None, reason, quiet);
            return None;
        }
        None => None,
    };
    if let (None, Some(credential), None) = (provider, credential, job_temp()) {
        signed_in_directory(credential);
    }
    // Leave no job state behind when there is no relay here and none can be started.
    let name = automatic_socket(url.as_deref());
    let running = job_temp()
        .is_some_and(|temp| crate::pass::socket_location(&temp.join("stoop").join(&name)).exists());
    if !running {
        if !may_start {
            return None;
        }
        if url.is_none() && crate::relay::hosted_origin().is_none() {
            // A source build has no hosted service; say nothing unless sharing was asked for.
            if has_key() {
                say_once(
                    None,
                    "this build of stoop has no hosted pass service",
                    quiet,
                );
            }
            return None;
        }
    }
    let state = match crate::journal::JobState::open() {
        Ok(state) => state,
        Err(reason) => {
            say_once(None, &reason, quiet);
            return None;
        }
    };
    let directory = state.directory_path();
    let outside = credential.and_then(|_| crate::login::outside_code());
    if let Some(reason) = provider
        .and_then(|provider| untrusted(provider, true))
        .or(outside)
    {
        say_once(Some(&directory), reason, quiet);
        return None;
    }
    let lease = lock_file(&directory, "lease", libc::LOCK_SH)?;
    let socket = directory.join(&name);
    if !connectable(&socket) {
        if !may_start {
            return None;
        }
        if let Err(reason) = start_relay(&directory, url.as_deref()) {
            say_once(Some(&directory), &reason, quiet);
            return None;
        }
    }
    Some(Attached {
        socket,
        directory,
        url,
        may_start,
        _lease: lease,
    })
}

/// The socket of the relay stoop starts for one target. Each service has its own, apart from
/// the `relay.sock` of an explicit `relay start`, so a step never publishes through a relay
/// another step pointed somewhere else. So does each Stoop token or login, since its relay
/// shares as that project.
pub(crate) fn automatic_socket(url: Option<&str>) -> String {
    let short = |value: &str| blake3::hash(value.as_bytes()).to_hex()[..12].to_owned();
    if let Some(url) = url {
        return format!("url-{}.sock", short(url));
    }
    match crate::login::credential() {
        Some(Ok(credential)) => format!("hosted-{}.sock", short(&credential.token)),
        _ => "hosted.sock".into(),
    }
}

/// Start the job's relay, once across the steps that ask for it together. A service that
/// refused or could not be reached is not asked again in this job.
fn start_relay(directory: &Path, url: Option<&str>) -> Result<(), String> {
    let _start =
        lock_file(directory, "relay.start", libc::LOCK_EX).ok_or("cannot lock the job state")?;
    if connectable(&directory.join(automatic_socket(url))) {
        return Ok(());
    }
    // A step with a key may be admitted where one without it was refused.
    let refused = directory.join(format!(
        "refused-{}-{}",
        &blake3::hash(automatic_socket(url).as_bytes()).to_hex()[..16],
        u8::from(has_key())
    ));
    // A signed-in directory outlives any one job, so a refusal there expires.
    let stale = SIGNED_IN.get().is_some()
        && std::fs::metadata(&refused)
            .and_then(|meta| meta.modified())
            .is_ok_and(|at| at.elapsed().is_ok_and(|age| age >= IDLE));
    if let Some(reason) = std::fs::read_to_string(&refused).ok().filter(|_| !stale) {
        return Err(reason);
    }
    let target = url.map_or(crate::relay::Target::Hosted, crate::relay::Target::Customer);
    let idle = if cfg!(debug_assertions) {
        env_str("STOOP_TEST_RELAY_IDLE_MS")
            .and_then(|value| value.parse().ok())
            .map_or(IDLE, Duration::from_millis)
    } else {
        IDLE
    };
    crate::relay::start(target, Some(idle)).map_err(|error| match error {
        crate::relay::StartError::Setup(reason) => reason,
        crate::relay::StartError::Service(reason) => {
            if let Ok(mut file) = private_file().create(true).truncate(true).open(&refused) {
                let _ = file.write_all(reason.as_bytes());
            }
            reason
        }
    })
}

fn connectable(socket: &Path) -> bool {
    crate::pass::connect_until(socket, Instant::now() + Duration::from_secs(1)).is_ok()
}

fn private_file() -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW);
    options
}

/// A locked file in the job state directory. The lock drops with the file, or the process.
pub(crate) fn lock_file(directory: &Path, name: &str, operation: libc::c_int) -> Option<File> {
    let file = private_file()
        .create(true)
        .truncate(false)
        .open(directory.join(name))
        .ok()?;
    // SAFETY: the descriptor is open for the lifetime of the returned file.
    while unsafe { libc::flock(file.as_raw_fd(), operation) } != 0 {
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return None;
        }
    }
    Some(file)
}

/// One line per reason per job, however many steps meet it.
fn say_once(directory: Option<&Path>, reason: &str, quiet: bool) {
    if quiet {
        return;
    }
    // Once a job; a signed-in directory serves many, so each run is told.
    if let Some(directory) = directory.filter(|_| SIGNED_IN.get().is_none()) {
        let marker = directory.join(format!(
            "said-{}",
            &blake3::hash(reason.as_bytes()).to_hex()[..16]
        ));
        if private_file()
            .create_new(true)
            .open(marker)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::AlreadyExists)
        {
            return;
        }
    }
    eprintln!(
        "stoop: shared passes off: {}; passes stay local",
        crate::run::safe(reason)
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_command_that_closes_stdout_and_stays_is_killed_at_the_deadline() {
        let command = CliMint {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "exec >&-; sleep 30".into()],
            env: Vec::new(),
        };
        let started = Instant::now();
        assert!(command.mint(started + Duration::from_millis(200)).is_err());
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn one_repository_has_one_path_and_a_fork_has_another() {
        let base = repository_path("git@github.com:Acme/App.git");
        assert_eq!(base, "github.com/Acme/App");
        for spelling in [
            "https://github.com/Acme/App",
            "https://user:secret@GitHub.com/Acme/App.git/",
            "git://github.com/Acme/App.git",
            "ssh://git@github.com/Acme/App.git",
        ] {
            assert_eq!(repository_path(spelling), base, "{spelling}");
        }
        assert_ne!(repository_path("git://github.com/fork/App.git"), base);
        assert_ne!(repository_path("git://gitlab.com/Acme/App.git"), base);
    }
}

//! Stoop's own sign-in, for CI without OIDC and for laptops: a project token in
//! `STOOP_TOKEN`, or the token `stoop login` keeps in the user's config. The
//! reports service trades either for a short token the pass service verifies
//! like a CI provider's.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::metrics::send::{self, Response};
use crate::run::env_str;

const REPORTS: &str = "https://reports.stoop.build";
const PROJECT_TOKEN: &str = "stoop_pt1_";
const LOGIN_TOKEN: &str = "stoop_lt1_";
const CALL: Duration = Duration::from_secs(10);

/// A Stoop token and the repository a login is asked about.
#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct Credential {
    pub(crate) token: String,
    /// `host/owner/name` of the repository's origin.
    pub(crate) repository: Option<String>,
}

/// The sign-in service of this build. Only builds with a hosted pass service
/// have one; a debug build may name a loopback stand-in.
fn origin() -> Option<String> {
    if cfg!(debug_assertions) {
        if let Some(url) = env_str("STOOP_TEST_REPORTS_ORIGIN") {
            return crate::http::is_loopback_http(&url).then_some(url);
        }
    }
    crate::relay::hosted_origin().map(|_| REPORTS.to_owned())
}

/// Where the reports service trades a credential for a job token.
pub(crate) fn exchange_url() -> Option<String> {
    origin().map(|origin| format!("{origin}/v1/exchange"))
}

fn valid_token(token: &str) -> bool {
    token.len() <= 128
        && [PROJECT_TOKEN, LOGIN_TOKEN].iter().any(|prefix| {
            token.strip_prefix(prefix).is_some_and(|secret| {
                !secret.is_empty()
                    && secret
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
        })
}

/// What this run signs in with: `STOOP_TOKEN` wherever it is set, else, outside
/// CI Stoop knows, the login for this repository.
pub(crate) fn credential() -> Option<&'static Result<Credential, &'static str>> {
    static CREDENTIAL: LazyLock<Option<Result<Credential, &'static str>>> = LazyLock::new(resolve);
    CREDENTIAL.as_ref()
}

fn resolve() -> Option<Result<Credential, &'static str>> {
    if let Some(token) = crate::run::stoop_token_value() {
        let token = token.to_str().map(str::trim).unwrap_or_default();
        if token.is_empty() {
            return None;
        }
        return Some(if valid_token(token) {
            Ok(Credential {
                token: token.to_owned(),
                repository: repository(),
            })
        } else {
            Err("STOOP_TOKEN is not a Stoop token")
        });
    }
    if crate::hosted::provider().is_some() {
        return None;
    }
    // Ask git only once there is a login to use.
    let logins = read_logins()
        .ok()
        .map(|logins| logins.hosts)
        .filter(|hosts| !hosts.is_empty())?;
    let repository = repository()?;
    let token = logins
        .get(&repository)
        .filter(|token| valid_token(token))?
        .clone();
    Some(Ok(Credential {
        token,
        repository: Some(repository),
    }))
}

/// Whether a CI system Stoop does not otherwise know says this job builds a
/// fork's code: Azure Pipelines and Jenkins name one.
pub(crate) fn outside_code() -> Option<&'static str> {
    let azure = env_str("SYSTEM_PULLREQUEST_ISFORK")
        .is_some_and(|value| value.eq_ignore_ascii_case("true"));
    (azure || env_str("CHANGE_FORK").is_some()).then_some("this job runs a fork's code")
}

/// `host/owner/name` of the origin of the repository around the working
/// directory.
fn repository() -> Option<String> {
    let output = std::process::Command::new("git")
        .args(["config", "--get", "remote.origin.url"])
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .output()
        .ok()
        .filter(|output| output.status.success())?;
    let remote = String::from_utf8(output.stdout).ok()?;
    let path = crate::hosted::repository_path(remote.trim());
    let (host, name) = path.split_once('/')?;
    // A query or fragment in the origin can carry a credential.
    (host.contains('.') && !name.is_empty() && !path.contains(['?', '#'])).then_some(path)
}

/// What the user's login file holds.
#[derive(Default, Deserialize, Serialize)]
struct Logins {
    /// One token per repository.
    #[serde(default)]
    hosts: BTreeMap<String, String>,
    /// Tokens signed out here that the service has not confirmed it dropped.
    /// Nothing signs in with them; each login and logout tries again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    revoke: Vec<String>,
}

fn login_file() -> Option<PathBuf> {
    let absolute = |name: &str| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    let base = absolute("XDG_CONFIG_HOME").or_else(|| Some(absolute("HOME")?.join(".config")))?;
    Some(base.join("stoop").join("login.json"))
}

fn read_logins() -> Result<Logins, String> {
    let path = login_file().ok_or("set HOME to keep a login")?;
    match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|_| format!("{} is not a login file", path.display())),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(Logins::default()),
        Err(error) => Err(format!("cannot read {}: {error}", path.display())),
    }
}

/// Write the logins so that only their user can read them.
fn write_logins(logins: &Logins) -> Result<(), String> {
    let path = login_file().ok_or("set HOME to keep a login")?;
    let failed = |error: std::io::Error| format!("cannot write {}: {error}", path.display());
    let parent = path.parent().ok_or("invalid login path")?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)
        .map_err(failed)?;
    let partial = path.with_extension(format!("tmp-{}", std::process::id()));
    let _ = std::fs::remove_file(&partial);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&partial)
        .map_err(failed)?;
    let bytes = serde_json::to_vec(logins).map_err(|_| "cannot write the login")?;
    file.write_all(&bytes).map_err(failed)?;
    std::fs::rename(&partial, &path).map_err(failed)
}

/// Change the login file while no other stoop does, so that concurrent logins
/// and logouts keep each other's tokens.
fn update_logins<T>(change: impl FnOnce(&mut Logins) -> T) -> Result<T, String> {
    let path = login_file().ok_or("set HOME to keep a login")?;
    let parent = path.parent().ok_or("invalid login path")?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)
        .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
    let _lock = crate::hosted::lock_file(parent, "login.lock", libc::LOCK_EX)
        .ok_or("cannot lock the login file")?;
    let mut logins = read_logins()?;
    let out = change(&mut logins);
    write_logins(&logins)?;
    Ok(out)
}

/// What a refusal from the sign-in service means to the person reading it.
fn refused(status: u16, refusal: &str) -> &'static str {
    match (status, refusal) {
        (_, "login") => "your Stoop sign-in has ended; run `stoop login`",
        (_, "token") => "this project token was revoked",
        (_, "push") => "you cannot push to this repository",
        (_, "maintain") => "only a maintainer of this repository can manage its tokens",
        (_, "installation") => "install the Stoop GitHub App on this repository",
        (_, "host") => "run `stoop login` in this repository",
        (_, "repository") => "your sign-in cannot see this repository",
        (_, "limit") => "this project has as many tokens as it may",
        (_, "archived") => "this repository is archived",
        (_, "moved") => "this repository was renamed or transferred; create a new token",
        (_, "private") => "project tokens work only for public repositories on this code host",
        (410, _) => "the sign-in request expired; run `stoop login` again",
        (404, _) => "the sign-in service does not serve this",
        (429, _) => "the sign-in service is busy; try again shortly",
        _ => "the sign-in service is unreachable",
    }
}

/// POST one request. An answer outside 2xx is its status and refusal.
fn call(
    url: &str,
    token: &str,
    body: &Value,
    deadline: Instant,
    curl: &Path,
) -> Result<Value, &'static str> {
    let (response, output) = send::post_identity(
        url,
        crate::http::is_loopback_http(url),
        &body.to_string(),
        token,
        deadline,
        curl,
    );
    let answer: Value = serde_json::from_slice(&output).unwrap_or_default();
    match response {
        Response::Http(200..=299) => Ok(answer),
        Response::Http(status) => Err(refused(
            status,
            answer
                .get("refusal")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        )),
        Response::MissingCurl => Err("curl is unavailable"),
        _ => Err("the sign-in service is unreachable"),
    }
}

/// Trade a credential for a job token. `run` keeps one relay's tokens one run.
pub(crate) fn exchange(
    url: &str,
    credential: &Credential,
    run: &str,
    deadline: Instant,
    curl: &Path,
) -> Result<String, &'static str> {
    let mut body = json!({"audience": crate::hosted::PASS_AUDIENCE, "run": run});
    // A project token names its own repository.
    if credential.token.starts_with(LOGIN_TOKEN) {
        let repository = credential
            .repository
            .as_deref()
            .ok_or("this directory has no origin repository")?;
        body["repository"] = json!(repository);
    }
    let answer = call(url, &credential.token, &body, deadline, curl)?;
    answer
        .get("token")
        .and_then(Value::as_str)
        .filter(|token| crate::hosted::valid_token(token))
        .map(str::to_owned)
        .ok_or("the sign-in service returned no token")
}

/// A random run identifier in UUID form.
pub(crate) fn run_id() -> Result<String, &'static str> {
    let mut bytes = [0u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes)
        .map_err(|_| "cannot make a run identifier")?;
    bytes[6] = bytes[6] & 0x0f | 0x40;
    bytes[8] = bytes[8] & 0x3f | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

fn post(path: &str, token: &str, body: &Value) -> Result<Value, String> {
    let origin = origin().ok_or("this build of stoop has no hosted service")?;
    call(
        &format!("{origin}{path}"),
        token,
        body,
        Instant::now() + CALL,
        Path::new("curl"),
    )
    .map_err(str::to_owned)
}

/// The code host `--host` names, else the origin's, else GitHub.
fn chosen_host(args: &[OsString]) -> Result<String, String> {
    match args {
        [] => Ok(repository()
            .and_then(|path| path.split('/').next().map(str::to_owned))
            .unwrap_or_else(|| "github.com".into())),
        [flag, host] if flag == "--host" => host
            .to_str()
            .map(str::to_ascii_lowercase)
            .ok_or_else(|| "invalid host".into()),
        _ => Err("usage: stoop login|logout [--host HOST]".into()),
    }
}

fn sign_in(host: &str) -> Result<(), String> {
    // A login file that cannot be read stops this before anyone approves it.
    read_logins()?;
    let repository = repository().ok_or("run this in a repository with an origin remote")?;
    if repository.split('/').next() != Some(host) {
        return Err("the selected host does not match this repository".into());
    }
    let started = post(
        "/v1/login/start",
        "",
        &json!({"host": host, "repository": repository}),
    )
    .map_err(|error| {
        if error == refused(404, "") {
            format!("the sign-in service does not offer {host}")
        } else {
            error
        }
    })?;
    let field = |name: &str| started.get(name).and_then(Value::as_str);
    let (Some(device), Some(code), Some(url)) = (
        field("device_code"),
        field("user_code"),
        field("verify_url"),
    ) else {
        return Err("the sign-in service returned no code".into());
    };
    eprintln!("Open {}", crate::run::safe(url));
    eprintln!("and enter the code {}", crate::run::safe(code));
    let number = |name: &str, fallback: u64| {
        started
            .get(name)
            .and_then(Value::as_u64)
            .unwrap_or(fallback)
    };
    let interval = Duration::from_secs(number("interval", 5).clamp(1, 30));
    let deadline = Instant::now() + Duration::from_secs(number("expires_in", 600).min(900));
    let poll = json!({"device_code": device});
    while Instant::now() < deadline {
        std::thread::sleep(interval);
        let answer = match post("/v1/login/poll", "", &poll) {
            Ok(answer) => answer,
            // A busy or unreachable service is asked again until the code expires.
            Err(error) if error == refused(0, "") || error == refused(429, "") => continue,
            Err(error) => return Err(error),
        };
        if let Some(token) = answer
            .get("token")
            .and_then(Value::as_str)
            .filter(|token| valid_token(token) && token.starts_with(LOGIN_TOKEN))
        {
            update_logins(|logins| {
                if let Some(previous) = logins.hosts.insert(repository.clone(), token.to_owned()) {
                    logins.revoke.push(previous);
                }
            })?;
            eprintln!("Signed in to {host}.");
            // What this replaces is dropped at the service; a failure is retried.
            if !revoke()? {
                eprintln!("stoop login: the earlier sign-in is not yet revoked; `stoop logout` retries it");
            }
            return Ok(());
        }
    }
    Err(refused(410, "").to_owned())
}

/// Ask the service to drop every signed-out token, keeping those it did not
/// confirm. Reports whether all are gone.
fn revoke() -> Result<bool, String> {
    let mut dropped = read_logins()?.revoke;
    if dropped.is_empty() {
        return Ok(true);
    }
    dropped.retain(|token| post("/v1/logout", token, &json!({})).is_ok());
    update_logins(|logins| {
        logins.revoke.retain(|token| !dropped.contains(token));
        logins.revoke.is_empty()
    })
}

fn sign_out(host: &str) -> Result<(), String> {
    let logins = read_logins()?;
    let repository = repository().ok_or("run this in a repository with an origin remote")?;
    if repository.split('/').next() != Some(host) {
        return Err("the selected host does not match this repository".into());
    }
    if !logins.hosts.contains_key(&repository) && logins.revoke.is_empty() {
        eprintln!("Not signed in to {host}.");
        return Ok(());
    }
    update_logins(|logins| {
        let held = logins.hosts.remove(&repository);
        logins.revoke.extend(held);
    })?;
    if !revoke()? {
        return Err(
            "signed out here, but the service did not confirm; run `stoop logout` again".into(),
        );
    }
    eprintln!("Signed out of {host}.");
    Ok(())
}

fn finish(command: &str, result: Result<(), String>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("stoop {command}: {}", crate::run::safe(&error));
            1
        }
    }
}

pub(crate) fn login_cmd(args: &[OsString]) -> i32 {
    finish("login", chosen_host(args).and_then(|host| sign_in(&host)))
}

pub(crate) fn logout_cmd(args: &[OsString]) -> i32 {
    finish("logout", chosen_host(args).and_then(|host| sign_out(&host)))
}

/// `stoop ci token`: create, list and revoke this repository's project tokens.
pub(crate) fn token_cmd(args: &[OsString]) -> i32 {
    let words: Option<Vec<&str>> = args.iter().map(|arg| arg.to_str()).collect();
    finish(
        "ci token",
        match words.as_deref() {
            Some([]) => create_token(""),
            Some(["--name", name]) => create_token(name),
            Some(["list"]) => list_tokens(),
            Some(["revoke", id]) => revoke_token(id),
            _ => Err("usage: stoop ci token [--name NAME] | list | revoke ID".into()),
        },
    )
}

/// The signed-in user's token and repository.
fn maintainer() -> Result<(String, String), String> {
    let repository = repository().ok_or("run this in a repository with an origin remote")?;
    let token = read_logins()?
        .hosts
        .remove(&repository)
        .ok_or_else(|| format!("run `stoop login` first to sign in to {repository}"))?;
    Ok((token, repository))
}

fn create_token(name: &str) -> Result<(), String> {
    use std::io::IsTerminal as _;
    let (token, repository) = maintainer()?;
    let answer = post(
        "/v1/tokens",
        &token,
        &json!({"repository": repository, "name": name}),
    )?;
    let created = answer
        .get("token")
        .and_then(Value::as_str)
        .filter(|token| valid_token(token))
        .ok_or("the sign-in service returned no token")?;
    let mut stdout = std::io::stdout().lock();
    // A pipe gets the token alone, as `stoop ci key` gives a key.
    let end = if stdout.is_terminal() { "\n" } else { "" };
    write!(stdout, "{created}{end}")
        .and_then(|()| stdout.flush())
        .map_err(|_| "cannot write the token".into())
}

fn list_tokens() -> Result<(), String> {
    let (token, repository) = maintainer()?;
    let answer = post(
        "/v1/tokens/list",
        &token,
        &json!({"repository": repository}),
    )?;
    let tokens = answer.get("tokens").and_then(Value::as_array);
    for entry in tokens.into_iter().flatten() {
        let field =
            |name| crate::run::safe(entry.get(name).and_then(Value::as_str).unwrap_or_default());
        println!("{}  {}  {}", field("id"), field("created"), field("name"));
    }
    Ok(())
}

fn revoke_token(id: &str) -> Result<(), String> {
    let (token, repository) = maintainer()?;
    post(
        "/v1/tokens/revoke",
        &token,
        &json!({"repository": repository, "id": id}),
    )?;
    eprintln!("Revoked {}.", crate::run::safe(id));
    Ok(())
}

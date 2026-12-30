use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub(crate) const DEFAULT_URL: &str = "https://metrics.stoop.build/v1/reports";

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Response {
    Http(u16),
    Timeout,
    Connect,
    MissingCurl,
    Curl(Option<i32>),
    Invalid(&'static str),
}

impl Response {
    pub fn retryable(&self) -> bool {
        matches!(self, Self::Timeout | Self::Connect)
    }
    pub fn reason(&self) -> String {
        match self {
            Self::Http(code) => format!("HTTP {code}"),
            Self::Timeout => "timed out after 2s".into(),
            Self::Connect => "could not connect".into(),
            Self::MissingCurl => "curl not found".into(),
            Self::Curl(Some(code)) => format!("curl failed (exit {code})"),
            Self::Invalid(reason) => (*reason).into(),
            Self::Curl(None) => "curl failed (terminated)".into(),
        }
    }
}

pub(crate) fn url() -> Option<(String, bool)> {
    let value = match std::env::var("STOOP_REPORT_URL") {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => DEFAULT_URL.to_owned(),
        Err(_) => return None,
    };
    valid_url(&value).map(|loopback| (value, loopback))
}

pub(crate) fn valid_url(value: &str) -> Option<bool> {
    if value.len() > 1024
        || value.bytes().any(|byte| {
            byte.is_ascii_control() || byte.is_ascii_whitespace() || byte == b'\\' || byte == b'"'
        })
    {
        return None;
    }
    let (scheme, rest) = value.split_once("://")?;
    if scheme != "https" && scheme != "http" {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return None;
    }
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']')? + 1;
        let after = &authority[end..];
        let port = if after.is_empty() {
            None
        } else {
            Some(after.strip_prefix(':')?)
        };
        (&authority[..end], port)
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    if host.is_empty() || port.is_some_and(|p| p.parse::<u16>().ok().filter(|&n| n != 0).is_none())
    {
        return None;
    }
    let loopback = host == "127.0.0.1" || host == "[::1]";
    if scheme == "http" && !loopback {
        return None;
    }
    Some(loopback && scheme == "http")
}
fn valid_token_url(value: &str) -> bool {
    if valid_url(value).is_none() || value.contains('#') {
        return false;
    }
    let Some(rest) = value.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    let host = authority.strip_suffix(":443").unwrap_or(authority);
    let Some(prefix) = host.strip_suffix(".actions.githubusercontent.com") else {
        return false;
    };
    !prefix.is_empty()
        && prefix.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

pub(crate) struct Credentials {
    url: String,
    token: String,
}
impl Credentials {
    pub(crate) fn from_parts(url: String, token: String) -> Self {
        Self { url, token }
    }

    pub(crate) fn validate(&self) -> Result<(), Response> {
        if !valid_token_url(&self.url) {
            return Err(Response::Invalid("invalid token request URL"));
        }
        if self.token.len() > 8192
            || self
                .token
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(Response::Invalid("invalid token request credentials"));
        }
        Ok(())
    }
}

pub(crate) fn credentials() -> Option<Credentials> {
    Some(Credentials {
        url: crate::run::id_token_string("ACTIONS_ID_TOKEN_REQUEST_URL")?,
        token: crate::run::id_token_string("ACTIONS_ID_TOKEN_REQUEST_TOKEN")?,
    })
}

fn encode_query(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(byte as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

fn valid_jwt(value: &str) -> bool {
    value.len() <= 8192
        && value.split('.').count() == 3
        && value.split('.').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

pub(crate) fn token(
    credentials: &Credentials,
    audience: &str,
    deadline: Instant,
) -> Result<String, Response> {
    token_with_curl(
        credentials,
        audience,
        deadline,
        std::path::Path::new("curl"),
    )
}

pub(crate) fn token_with_curl(
    credentials: &Credentials,
    audience: &str,
    deadline: Instant,
    executable: &std::path::Path,
) -> Result<String, Response> {
    credentials.validate()?;
    let separator = if credentials.url.contains('?') {
        '&'
    } else {
        '?'
    };
    let url = format!(
        "{}{separator}audience={}",
        credentials.url,
        encode_query(audience)
    );
    let config = format!(
        "url = {}\nheader = {}\nuser-agent = \"stoop\"\n",
        crate::http::quote(&url),
        crate::http::quote(&format!("Authorization: Bearer {}", credentials.token))
    );
    let (response, output) = curl(&config, false, deadline, 2.0, true, executable);
    match response {
        Response::Http(200..=299) => {
            let value = serde_json::from_slice::<serde_json::Value>(&output)
                .ok()
                .and_then(|json| {
                    json.get("value")
                        .and_then(|value| value.as_str())
                        .map(str::to_owned)
                })
                .filter(|value| valid_jwt(value))
                .ok_or(Response::Invalid("invalid token response"))?;
            Ok(value)
        }
        other => Err(other),
    }
}

pub(crate) fn post(
    url: &str,
    loopback_http: bool,
    body: &str,
    token: &str,
    deadline: Instant,
) -> Response {
    send(url, loopback_http, body, token, deadline, false).0
}

/// A call to Stoop's sign-in service, which asks a code host before answering
/// and so may take longer than a report upload.
pub(crate) fn post_identity(
    url: &str,
    loopback_http: bool,
    body: &str,
    token: &str,
    deadline: Instant,
    executable: &std::path::Path,
) -> (Response, Vec<u8>) {
    let config = format!("url = {}\nheader = \"Content-Type: application/json\"\nheader = {}\nuser-agent = \"stoop\"\ndata-binary = {}\n",
        crate::http::quote(url),
        crate::http::quote(&format!("Authorization: Bearer {token}")),
        crate::http::quote(body));
    curl(&config, loopback_http, deadline, 10.0, true, executable)
}

/// [`post`] that also returns the response body.
pub(crate) fn post_for_body(
    url: &str,
    loopback_http: bool,
    body: &str,
    token: &str,
    deadline: Instant,
) -> (Response, Vec<u8>) {
    send(url, loopback_http, body, token, deadline, true)
}

fn send(
    url: &str,
    loopback_http: bool,
    body: &str,
    token: &str,
    deadline: Instant,
    capture_body: bool,
) -> (Response, Vec<u8>) {
    let config = format!("url = {}\nheader = \"Content-Type: application/json\"\nheader = {}\nuser-agent = \"stoop\"\ndata-binary = {}\n",
        crate::http::quote(url),
        crate::http::quote(&format!("Authorization: Bearer {token}")),
        crate::http::quote(body));
    curl(
        &config,
        loopback_http,
        deadline,
        2.0,
        capture_body,
        std::path::Path::new("curl"),
    )
}

fn curl(
    config: &str,
    loopback_http: bool,
    deadline: Instant,
    seconds: f64,
    capture_body: bool,
    executable: &std::path::Path,
) -> (Response, Vec<u8>) {
    use std::os::unix::io::AsRawFd;
    use std::os::unix::process::CommandExt;
    let remaining = deadline
        .saturating_duration_since(Instant::now())
        .as_secs_f64()
        .min(seconds);
    if remaining <= 0.0 {
        return (Response::Timeout, Vec::new());
    }
    let mut command = Command::new(executable);
    crate::journal::configure_locked_helper(&mut command);
    command.process_group(0);
    command.args([
        "-q",
        "--proto",
        if loopback_http {
            "=http,https"
        } else {
            "=https"
        },
        "--silent",
        "--show-error",
        "--connect-timeout",
        "1",
        "--max-time",
        &format!("{remaining:.3}"),
        "--max-redirs",
        "0",
        "--max-filesize",
        if capture_body { "16384" } else { "8192" },
    ]);
    if !capture_body {
        command.args(["--output", "/dev/null"]);
    }
    command
        .args(["--write-out", "\n%{http_code}", "--config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return (Response::MissingCurl, Vec::new())
        }
        Err(_) => return (Response::Curl(None), Vec::new()),
    };
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    for fd in [input.as_raw_fd(), output.as_raw_fd()] {
        // SAFETY: the descriptors are owned, open pipes.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            terminate(&mut child);
            return (Response::Curl(None), Vec::new());
        }
    }
    let mut written = 0;
    let mut bytes = Vec::new();
    let mut eof = false;
    let mut status = None;
    loop {
        {
            match input.write(&config.as_bytes()[written..]) {
                Ok(n) => {
                    written += n;
                    if written == config.len() {
                        drop(input);
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => {
                    terminate(&mut child);
                    return (Response::Curl(None), Vec::new());
                }
            }
        }
        if Instant::now() >= deadline {
            terminate(&mut child);
            return (Response::Timeout, Vec::new());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    loop {
        let mut chunk = [0u8; 4096];
        match output.read(&mut chunk) {
            Ok(0) => eof = true,
            Ok(n) => {
                bytes.extend_from_slice(&chunk[..n]);
                if bytes.len() > 16388 {
                    terminate(&mut child);
                    return (Response::Curl(Some(63)), Vec::new());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => {
                terminate(&mut child);
                return (Response::Curl(None), Vec::new());
            }
        }
        if status.is_none() {
            match child.try_wait() {
                Ok(value) => status = value,
                Err(_) => {
                    terminate(&mut child);
                    return (Response::Curl(None), Vec::new());
                }
            }
        }
        if let Some(exit) = status {
            if !exit.success() {
                let response = match exit.code() {
                    Some(28) => Response::Timeout,
                    Some(5..=7) => Response::Connect,
                    code => Response::Curl(code),
                };
                return (response, Vec::new());
            }
            if eof {
                if bytes.len() < 4 || bytes[bytes.len() - 4] != b'\n' {
                    return (Response::Curl(Some(0)), Vec::new());
                }
                let code = std::str::from_utf8(&bytes[bytes.len() - 3..])
                    .ok()
                    .and_then(|s| s.parse::<u16>().ok());
                bytes.truncate(bytes.len() - 4);
                return (
                    code.map(Response::Http).unwrap_or(Response::Curl(Some(0))),
                    bytes,
                );
            }
        }
        if Instant::now() >= deadline {
            terminate(&mut child);
            return (Response::Timeout, Vec::new());
        }
        std::thread::sleep(
            Duration::from_millis(5).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
}

fn terminate(child: &mut std::process::Child) {
    // SAFETY: the child was started in its own process group by this process.
    unsafe {
        libc::kill(-(child.id() as i32), libc::SIGKILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn token_url_accepts_only_github_actions_hosts() {
        for value in [
            "https://pipelines.actions.githubusercontent.com/token?api-version=2",
            "https://a.b.actions.githubusercontent.com:443/token",
        ] {
            assert!(valid_token_url(value), "{value}");
        }
        for value in [
            "http://127.0.0.1:1234/token",
            "https://evil.example/token",
            "https://actions.githubusercontent.com/token",
            "https://pipelines.actions.githubusercontent.com.evil.example/token",
            "https://evil.example@pipelines.actions.githubusercontent.com/token",
            "https://pipelines.actions.githubusercontent.com@evil.example/token",
            "https://pipelines.actions.githubusercontent.com:8443/token",
            "https://pipelines.actions.githubusercontent.com/token#fragment",
            "https://-bad.actions.githubusercontent.com/token",
            "https://a..actions.githubusercontent.com/token",
        ] {
            assert!(!valid_token_url(value), "{value}");
        }
    }

    #[test]
    fn jwt_and_audience_validation() {
        assert!(valid_jwt("header.payload.signature"));
        for token in [
            "",
            "a.b",
            "a..c",
            "a.b.c.d",
            "a.b.c=",
            "a.\nb.c",
            &format!("a.b.{}", "x".repeat(8192)),
        ] {
            assert!(!valid_jwt(token));
        }
        assert_eq!(
            encode_query("https://example.com/v1/reports?a=b&x=+"),
            "https%3A%2F%2Fexample.com%2Fv1%2Freports%3Fa%3Db%26x%3D%2B"
        );
    }

    #[test]
    fn url_admission_is_exact() {
        for value in [
            "http://127.0.0.1:9/v1",
            "http://[::1]:80/v1",
            "https://example.com/v1",
        ] {
            assert!(valid_url(value).is_some(), "{value}");
        }
        for value in [
            "http://localhost/v1",
            "http://127.0.0.2/v1",
            "http://127.0.0.1.example/v1",
            "http://127.0.0.1@evil.example/v1",
            "https://user:secret@example.com",
            "file:///tmp/file",
            "https://example.com\nheader=x",
            "https://example.com:0",
        ] {
            assert!(valid_url(value).is_none(), "{value}");
        }
    }
}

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

fn valid_url(value: &str) -> Option<bool> {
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

pub(crate) fn post(url: &str, loopback_http: bool, body: &str, deadline: Instant) -> Response {
    if Instant::now() >= deadline {
        return Response::Timeout;
    }
    let remaining = deadline
        .saturating_duration_since(Instant::now())
        .as_secs_f64()
        .min(2.0);
    if remaining <= 0.0 {
        return Response::Timeout;
    }
    let mut command = Command::new("curl");
    crate::journal::configure_locked_helper(&mut command);
    use std::os::unix::process::CommandExt;
    command.process_group(0);
    command
        .args([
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
            "8192",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Response::MissingCurl,
        Err(_) => return Response::Curl(None),
    };
    let config = format!("url = {}\nheader = \"Content-Type: application/json\"\nuser-agent = \"stoop\"\ndata-binary = {}\n", crate::http::quote(url), crate::http::quote(body));
    let written = child
        .stdin
        .take()
        .is_some_and(|mut input| input.write_all(config.as_bytes()).is_ok());
    if !written {
        terminate(&mut child);
        return Response::Curl(None);
    }
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(
                Duration::from_millis(5).min(deadline.saturating_duration_since(Instant::now())),
            ),
            Ok(None) => {
                terminate(&mut child);
                return Response::Timeout;
            }
            Err(_) => {
                terminate(&mut child);
                return Response::Curl(None);
            }
        }
    };
    match status.code() {
        Some(0) => {
            use std::os::unix::io::AsRawFd;
            let Some(mut stdout) = child.stdout.take() else {
                return Response::Curl(None);
            };
            // SAFETY: stdout is an open pipe owned by this process.
            let flags = unsafe { libc::fcntl(stdout.as_raw_fd(), libc::F_GETFL) };
            if flags < 0
                || unsafe {
                    libc::fcntl(stdout.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK)
                } < 0
            {
                return Response::Curl(None);
            }
            let mut bytes = [0u8; 3];
            let mut read = 0;
            while read < bytes.len() {
                match stdout.read(&mut bytes[read..]) {
                    Ok(0) => return Response::Curl(Some(0)),
                    Ok(n) => read += n,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(
                            Duration::from_millis(5)
                                .min(deadline.saturating_duration_since(Instant::now())),
                        );
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        terminate(&mut child);
                        return Response::Timeout;
                    }
                    Err(_) => return Response::Curl(Some(0)),
                }
            }
            std::str::from_utf8(&bytes)
                .ok()
                .and_then(|value| value.parse::<u16>().ok())
                .map(Response::Http)
                .unwrap_or(Response::Curl(Some(0)))
        }
        Some(28) => Response::Timeout,
        Some(5..=7) => Response::Connect,
        code => Response::Curl(code),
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

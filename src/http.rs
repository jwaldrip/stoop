pub(crate) fn quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::time::Instant;

/// Request bodies are either JSON or an already-open file. The latter is
/// streamed by curl without placing its contents, URL, or headers in argv.
#[cfg(unix)]
pub(crate) enum Body<'a> {
    Empty,
    Json(&'a str),
    File(&'a std::fs::File),
}

#[cfg(unix)]
pub(crate) struct Request<'a> {
    pub executable: &'a std::path::Path,
    pub method: &'a str,
    pub url: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
    pub body: Body<'a>,
    pub max_response: u64,
    pub deadline: Instant,
}

/// A bounded response streamed into an already-open sink. HTTP errors retain
/// their status, but never include response contents or request credentials.
#[cfg(unix)]
pub(crate) fn request(request: Request<'_>, output: &mut impl Write) -> Result<u16, &'static str> {
    let command = Command::new(request.executable);
    request_with_command(request, output, command)
}

#[cfg(unix)]
fn request_with_command(
    request: Request<'_>,
    output: &mut impl Write,
    mut command: Command,
) -> Result<u16, &'static str> {
    if !valid_url(request.url)
        || !matches!(request.method, "GET" | "POST" | "PUT")
        || request.headers.iter().any(|(name, value)| {
            name.is_empty()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                || value.bytes().any(|byte| byte.is_ascii_control())
        })
    {
        return Err("invalid HTTP request");
    }
    let remaining = request.deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err("HTTP request timed out");
    }

    let mut config = format!(
        "url = {}\nrequest = {}\n",
        quote(request.url),
        quote(request.method)
    );
    for (name, value) in request.headers {
        config.push_str("header = ");
        config.push_str(&quote(&format!("{name}: {value}")));
        config.push('\n');
    }
    match &request.body {
        Body::Empty => {}
        Body::Json(body) => {
            if body.bytes().any(|byte| byte.is_ascii_control()) {
                return Err("invalid JSON request body");
            }
            config.push_str("data-binary = ");
            config.push_str(&quote(body));
            config.push('\n');
        }
        Body::File(_) => config.push_str("upload-file = \"/dev/fd/3\"\n"),
    }

    if !request.executable.is_absolute() {
        return Err("invalid HTTP transport");
    }
    // The production caller supplies the command for the validated executable.
    crate::journal::configure_locked_helper(&mut command);
    command.env_remove("STOOP_SECRET_KEY");
    command.process_group(0);
    command
        .args([
            "-q",
            "--proto",
            if is_loopback_http(request.url) {
                "=http,https"
            } else {
                "=https"
            },
            "--silent",
            "--show-error",
            "--connect-timeout",
            "1",
            "--max-time",
            &format!("{:.3}", remaining.as_secs_f64().max(0.001)),
            "--max-redirs",
            "0",
            "--max-filesize",
            &request.max_response.to_string(),
            "--write-out",
            "\n%{http_code}",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if is_loopback_http(request.url) {
        command.args(["--noproxy", "*"]);
    }
    let upload_fd = if let Body::File(file) = request.body {
        use std::os::fd::{FromRawFd, OwnedFd};
        // SAFETY: F_DUPFD_CLOEXEC returns a fresh descriptor above the standard
        // streams and the descriptor reserved for curl's upload.
        let fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 4) };
        if fd < 0 {
            return Err("cannot prepare HTTP upload");
        }
        // SAFETY: fd is a new, owned descriptor returned by fcntl.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: owned keeps fd open until after spawn. dup2 affects only the child.
        unsafe {
            command.pre_exec(move || {
                if libc::dup2(fd, 3) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Some(owned)
    } else {
        None
    };
    let mut child = command.spawn().map_err(|_| "cannot start HTTP transport")?;
    drop(upload_fd);
    let Some(input) = child.stdin.take() else {
        terminate(&mut child);
        let _ = child.wait();
        return Err("cannot start HTTP transport");
    };
    let Some(mut stdout) = child.stdout.take() else {
        terminate(&mut child);
        let _ = child.wait();
        return Err("cannot start HTTP transport");
    };
    for fd in [input.as_raw_fd(), stdout.as_raw_fd()] {
        // SAFETY: each descriptor belongs to a live child pipe.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            terminate(&mut child);
            let _ = child.wait();
            return Err("cannot prepare HTTP transport");
        }
    }
    let mut input = Some(input);
    let mut written = 0;
    let mut tail = [0u8; 4];
    let mut tail_len = 0;
    let mut total = 0u64;
    let mut buffer = [0u8; 16384];
    let mut eof = false;
    let mut exit = None;
    let result = loop {
        let mut progressed = false;
        if let Some(writer) = input.as_mut() {
            match writer.write(&config.as_bytes()[written..]) {
                Ok(0) => break Err("HTTP transport closed its input"),
                Ok(n) => {
                    written += n;
                    progressed = true;
                    if written == config.len() {
                        input.take();
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => break Err("cannot write HTTP request"),
            }
        }
        if !eof {
            match stdout.read(&mut buffer) {
                Ok(0) => {
                    eof = true;
                    progressed = true;
                }
                Ok(n) => {
                    progressed = true;
                    let mut chunk = &buffer[..n];
                    if tail_len < 4 {
                        let take = (4 - tail_len).min(chunk.len());
                        tail[tail_len..tail_len + take].copy_from_slice(&chunk[..take]);
                        tail_len += take;
                        chunk = &chunk[take..];
                    }
                    if !chunk.is_empty() {
                        let count = chunk.len();
                        total = match total.checked_add(count as u64) {
                            Some(total) if total <= request.max_response => total,
                            _ => break Err("HTTP response exceeds limit"),
                        };
                        let from_tail = count.min(4);
                        if output.write_all(&tail[..from_tail]).is_err()
                            || output.write_all(&chunk[..count - from_tail]).is_err()
                        {
                            break Err("cannot write HTTP response");
                        }
                        tail.rotate_left(from_tail);
                        tail[4 - from_tail..].copy_from_slice(&chunk[count - from_tail..]);
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => break Err("cannot read HTTP response"),
            }
        }
        if exit.is_none() {
            match child.try_wait() {
                Ok(status) => exit = status,
                Err(_) => break Err("HTTP transport failed"),
            }
        }
        if let Some(status) = exit {
            if !status.success() {
                break Err("HTTP transport failed");
            }
            if eof && input.is_none() {
                break Ok(());
            }
        }
        let remaining = request.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break Err("HTTP request timed out");
        }
        if !progressed {
            let mut descriptors = [
                libc::pollfd {
                    fd: if eof { -1 } else { stdout.as_raw_fd() },
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: input.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                    events: libc::POLLOUT,
                    revents: 0,
                },
            ];
            let timeout = remaining.as_millis().saturating_add(1).min(50) as i32;
            // SAFETY: descriptors is a valid two-element array for the duration of poll.
            if unsafe { libc::poll(descriptors.as_mut_ptr(), descriptors.len() as _, timeout) } < 0
                && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted
            {
                break Err("HTTP transport poll failed");
            }
        }
    };
    if result.is_err() {
        terminate(&mut child);
    }
    let _ = child.wait();
    result?;
    if tail_len != 4 || tail[0] != b'\n' || !tail[1..].iter().all(u8::is_ascii_digit) {
        return Err("invalid HTTP response");
    }
    Ok(
        u16::from(tail[1] - b'0') * 100
            + u16::from(tail[2] - b'0') * 10
            + u16::from(tail[3] - b'0'),
    )
}

#[cfg(unix)]
fn terminate(child: &mut std::process::Child) {
    // SAFETY: curl was spawned into its own process group.
    unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
    let _ = child.kill();
}

#[cfg(unix)]
pub(crate) fn is_loopback_http(url: &str) -> bool {
    url.strip_prefix("http://")
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .is_some_and(|authority| {
            authority == "127.0.0.1"
                || authority.starts_with("127.0.0.1:")
                || authority == "[::1]"
                || authority.starts_with("[::1]:")
        })
}

#[cfg(unix)]
fn valid_url(url: &str) -> bool {
    if url.len() > 8192
        || url
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace() || byte == b'\\')
        || url.contains('#')
    {
        return false;
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    if scheme != "https" && !(scheme == "http" && is_loopback_http(url)) {
        return false;
    }
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    !authority.is_empty() && !authority.contains('@') && !authority.contains('"')
}

#[cfg(unix)]
pub(crate) fn service_origin(url: &str) -> Option<&str> {
    if !valid_url(url) {
        return None;
    }
    let (_, rest) = url.split_once("://")?;
    if rest.contains(['/', '?']) {
        return None;
    }
    Some(url)
}

/// Whether `url` names a host stoop itself serves. Shared passes are never hosted there: a
/// stoop-owned origin must not receive a customer's proofs, path lists or output objects, so the
/// relay refuses it. A lookalike such as `stoop.build.example.com` or `notstoop.build` is another
/// party's host and is not refused.
#[cfg(unix)]
pub(crate) fn stoop_hosted(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = if authority.starts_with('[') {
        authority
    } else {
        authority.split(':').next().unwrap_or_default()
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == "stoop.build" || host.ends_with(".stoop.build")
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::path::Path;
    use std::time::Duration;

    #[test]
    fn a_stalled_helper_is_terminated_at_the_deadline() {
        let executable = Path::new("/bin/sh");
        let mut command = Command::new(executable);
        command.args(["-c", "exec /bin/sleep 30", "--"]);
        let started = Instant::now();
        let result = request_with_command(
            Request {
                executable,
                method: "GET",
                url: "http://127.0.0.1:1",
                headers: &[],
                body: Body::Empty,
                max_response: 128,
                deadline: started + Duration::from_millis(100),
            },
            &mut std::io::sink(),
            command,
        );
        assert_eq!(result, Err("HTTP request timed out"));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn stoop_served_hosts_are_recognised_and_lookalikes_are_not() {
        for hosted in [
            "https://stoop.build",
            "https://stoop.build:443",
            "https://metrics.stoop.build",
            "https://passes.metrics.stoop.build",
            "https://STOOP.BUILD",
            "https://Metrics.Stoop.Build",
            "https://stoop.build.",
            "https://stoop.build/v1/reports",
            "https://user@stoop.build",
        ] {
            assert!(stoop_hosted(hosted), "{hosted}");
        }
        // Control: another party's host must pass, or the check would refuse everything.
        for other in [
            "https://stoop.build.example.com",
            "https://notstoop.build",
            "https://stoop-build.example.org",
            "https://passes.example.org",
            "https://example.com/stoop.build",
            "https://example.com?host=stoop.build",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
        ] {
            assert!(!stoop_hosted(other), "{other}");
        }
    }
}

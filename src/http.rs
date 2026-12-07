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

    let mut command = Command::new("curl");
    crate::journal::configure_locked_helper(&mut command);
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
    let Some(mut input) = child.stdin.take() else {
        terminate(&mut child);
        return Err("cannot start HTTP transport");
    };
    let Some(mut stdout) = child.stdout.take() else {
        terminate(&mut child);
        return Err("cannot start HTTP transport");
    };
    // The server may respond before reading the complete request. Writing in a
    // separate thread prevents a full response pipe from deadlocking stdin.
    let writer = std::thread::spawn(move || input.write_all(config.as_bytes()));
    let mut tail = Vec::with_capacity(4);
    let mut total = 0u64;
    let mut buffer = [0u8; 16384];
    let read_result = loop {
        match stdout.read(&mut buffer) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                let mut chunk = &buffer[..n];
                if tail.len() < 4 {
                    let take = (4 - tail.len()).min(chunk.len());
                    tail.extend_from_slice(&chunk[..take]);
                    chunk = &chunk[take..];
                }
                if chunk.is_empty() {
                    continue;
                }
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
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break Err("cannot read HTTP response"),
        }
    };
    if read_result.is_err() {
        terminate(&mut child);
    }
    let status = child.wait().map_err(|_| "HTTP transport failed");
    let written = writer.join().map_err(|_| "HTTP transport failed")?;
    read_result?;
    written.map_err(|_| "HTTP transport failed")?;
    if !status?.success() {
        return Err("HTTP transport failed");
    }
    if tail.len() != 4 || tail[0] != b'\n' || !tail[1..].iter().all(u8::is_ascii_digit) {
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
fn is_loopback_http(url: &str) -> bool {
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

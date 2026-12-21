use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::{mpsc, OnceLock};
use std::time::{Duration, Instant};

// GitHub can return 502 on large job lists, even at 50 rows on failed-only
// reruns. Keep the wider first-attempt pages for the common planner path.
pub(crate) fn jobs_per_page(attempt: u64) -> usize {
    if attempt > 1 {
        25
    } else {
        50
    }
}

// Unknown versions keep the existing behavior. Only an explicit older version removes the flag.
fn escape_flag_supported(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return true;
    };
    let Some(version) = text
        .strip_prefix("gh version ")
        .and_then(|s| s.split_whitespace().next())
    else {
        return true;
    };
    let numeric = version.split(['-', '+']).next().unwrap_or_default();
    let mut parts = numeric.split('.');
    let (Some(Ok(major)), Some(Ok(minor)), Some(Ok(patch)), None) = (
        parts.next().map(str::parse::<u64>),
        parts.next().map(str::parse::<u64>),
        parts.next().map(str::parse::<u64>),
        parts.next(),
    ) else {
        return true;
    };
    (major, minor, patch) >= (2, 97, 0)
}

pub(crate) fn log_escape_flag(deadline: Instant) -> Option<&'static str> {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    let supported = SUPPORTED.get_or_init(|| {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return true;
        };
        let end = Instant::now() + remaining.min(Duration::from_secs(5));
        let Ok(mut child) = Command::new("gh")
            .arg("--version")
            .current_dir("/")
            .env("GH_PROMPT_DISABLED", "1")
            .env("GH_PAGER", "cat")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        else {
            return true;
        };
        let Some(mut stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return true;
        };
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let result = (&mut stdout)
                .take(4097)
                .read_to_end(&mut bytes)
                .map(|_| bytes);
            let _ = tx.send(result);
        });
        let bytes = match rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
            Ok(Ok(bytes)) if bytes.len() <= 4096 => bytes,
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return true;
            }
        };
        loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => return escape_flag_supported(&bytes),
                Ok(Some(_)) | Err(_) => return true,
                Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(10)),
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return true;
                }
            }
        }
    });
    supported.then_some("--allow-escape-sequences")
}

#[cfg(test)]
mod tests {
    use super::escape_flag_supported;

    #[test]
    fn explicit_old_versions_are_the_only_versions_without_the_flag() {
        assert!(!escape_flag_supported(b"gh version 2.96.0 (date)"));
        assert!(!escape_flag_supported(b"gh version 2.96.0+vendor.1"));
        assert!(!escape_flag_supported(b"gh version 2.96.0-rc.1"));
        for version in [
            "gh version 2.97.0",
            "gh version 2.100.1",
            "gh version DEV",
            "garbage",
        ] {
            assert!(escape_flag_supported(version.as_bytes()), "{version}");
        }
    }
}

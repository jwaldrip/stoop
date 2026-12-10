//! Start test subjects without unrelated descriptors inherited from the test runner.
#![allow(dead_code)]

use std::process::Command;

/// Apply before adding any `pre_exec` hook that supplies a descriptor the test intends to pass.
pub fn isolate(command: &mut Command) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            command.pre_exec(|| {
                // CLOSE_RANGE_CLOEXEC; keep the descriptors open until the child's exec.
                if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 1u32 << 2) == 0 {
                    return Ok(());
                }
                let mut limit: libc::rlimit = std::mem::zeroed();
                if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let end = limit.rlim_cur.min(i32::MAX as libc::rlim_t) as i32;
                for fd in 3..end {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags >= 0 && libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = command;
}

pub fn command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut command = Command::new(program);
    isolate(&mut command);
    command
}
pub fn git(root: &std::path::Path, args: &[&str]) {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .expect("git runs");
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

pub fn stoop() -> Command {
    let mut result = command(env!("CARGO_BIN_EXE_stoop"));
    for name in [
        "GITHUB_OUTPUT",
        "GITHUB_ENV",
        "GITHUB_PATH",
        "GITHUB_STATE",
        "GITHUB_STEP_SUMMARY",
    ] {
        result.env_remove(name);
    }
    result.env("STOOP_REPORT", "off");
    result
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Observer {
    Overlay,
    Ptrace,
    Dtrace,
    Unavailable,
}

pub fn observer() -> Observer {
    match std::env::var("STOOP_OBSERVER").as_deref() {
        Ok("overlay") => Observer::Overlay,
        Ok("ptrace") => Observer::Ptrace,
        Ok("dtrace") => Observer::Dtrace,
        _ if cfg!(target_os = "linux") => Observer::Ptrace,
        _ if cfg!(target_os = "macos")
            && std::env::var("STOOP_MACOS_TRACE").as_deref() == Ok("dtrace") =>
        {
            Observer::Dtrace
        }
        _ => Observer::Unavailable,
    }
}

thread_local! {
    static TRACER_PINNED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub struct TracerPin(bool);

pub fn pin_tracer() -> TracerPin {
    TracerPin(TRACER_PINNED.with(|pinned| pinned.replace(true)))
}

impl Drop for TracerPin {
    fn drop(&mut self) {
        TRACER_PINNED.with(|pinned| pinned.set(self.0));
    }
}

pub fn tracer_pinned() -> bool {
    TRACER_PINNED.with(std::cell::Cell::get)
}

/// The observer a pinned test asks for on macOS.
///
/// DTrace is opt-in there. A job that did not select it expects the run to
/// stay untraced, so the pin passes an explicit `auto`: that keeps the default
/// selection and still overrides an observer exported by the job.
pub fn macos_pinned_observer(macos_trace: Option<&str>, observer: Option<&str>) -> &'static str {
    if macos_trace == Some("dtrace") || observer == Some("dtrace") {
        "dtrace"
    } else {
        "auto"
    }
}

pub fn add_tracer(command: &mut Command, pinned: bool) {
    if pinned {
        #[cfg(target_os = "linux")]
        command.args(["--observer", "ptrace"]);
        #[cfg(target_os = "macos")]
        command.args([
            "--observer",
            macos_pinned_observer(
                std::env::var("STOOP_MACOS_TRACE").ok().as_deref(),
                std::env::var("STOOP_OBSERVER").ok().as_deref(),
            ),
        ]);
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = command;
    }
}

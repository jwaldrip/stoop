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
    result.env_remove("STOOP_ENABLE_CI_ENV");
    result.env("STOOP_REPORT", "off");
    result
}

/// Preserve the selected overlay tier when a fixture clears unrelated environment.
pub fn preserve_observer(command: &mut Command) {
    if let Some(value) = std::env::var_os("STOOP_OVERLAY_TIERS") {
        command.env("STOOP_OVERLAY_TIERS", value);
    }
}

/// Force Unix overlay startup to fail before the command is launched.
#[cfg(unix)]
pub fn fail_overlay_start(command: &mut Command, root: &std::path::Path) {
    command.env("TMPDIR", root.join("missing-overlay-temp"));
}

pub trait ClearStoopEnv {
    fn clear_stoop_env(&mut self) -> &mut Self;
}

impl ClearStoopEnv for Command {
    fn clear_stoop_env(&mut self) -> &mut Self {
        self.env_clear();
        preserve_observer(self);
        self
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Observer {
    Overlay,
    Unavailable,
}

pub fn observer_for(os: &str, windows_supported: bool) -> Observer {
    if os == "linux" || os == "macos" || (os == "windows" && windows_supported) {
        Observer::Overlay
    } else {
        Observer::Unavailable
    }
}

#[cfg(windows)]
pub fn windows_overlay_supported() -> bool {
    #[repr(C)]
    struct Version {
        size: u32,
        major: u32,
        minor: u32,
        build: u32,
        platform: u32,
        service_pack: [u16; 128],
    }
    #[link(name = "ntdll")]
    extern "system" {
        fn RtlGetVersion(version: *mut Version) -> i32;
    }
    let mut version: Version = unsafe { std::mem::zeroed() };
    version.size = std::mem::size_of::<Version>() as u32;
    unsafe { RtlGetVersion(&mut version) >= 0 && version.build >= 26100 }
}

pub fn observer() -> Observer {
    #[cfg(windows)]
    let windows_supported = windows_overlay_supported();
    #[cfg(not(windows))]
    let windows_supported = false;
    observer_for(std::env::consts::OS, windows_supported)
}

pub fn forced_nfs_tier() -> bool {
    // Only a forced tier is known here; hosted runners choose FUSE when it is unset.
    std::env::var("STOOP_OVERLAY_TIERS").as_deref() == Ok("nfs-sudo")
}

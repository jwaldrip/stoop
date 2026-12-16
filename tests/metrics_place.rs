#![cfg(unix)]

mod support;

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "stoop-place-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn command(&self) -> Command {
        let mut command = support::stoop();
        command
            .env_clear()
            .env("HOME", &self.0)
            .env("RUNNER_TEMP", &self.0)
            .env("STOOP_REPORT", "on")
            .arg("report");
        command
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn other_ci_and_elevated_neither_write_nor_send() {
    type Case<'a> = (&'a [(&'a str, &'a str)], &'a str);
    let cases: &[Case<'_>] = &[
        (&[("ACT", "true"), ("GITHUB_ACTIONS", "true")], "ACT is set"),
        (&[("GITHUB_ACTIONS", "false")], "GITHUB_ACTIONS is set"),
        (&[("CI", "")], "CI is set"),
        (&[("JENKINS_URL", "")], "JENKINS_URL is set"),
        (&[("JENKINS_HOME", "")], "JENKINS_HOME is set"),
        (&[("TEAMCITY_VERSION", "")], "TEAMCITY_VERSION is set"),
        (&[("TF_BUILD", "")], "TF_BUILD is set"),
        (&[("CODEBUILD_BUILD_ID", "")], "CODEBUILD_BUILD_ID is set"),
        (&[("SUDO_UID", "1")], "another user (SUDO_UID)"),
        (&[("SUDO_USER", "x")], "another user (SUDO_USER)"),
        (&[("DOAS_USER", "x")], "another user (DOAS_USER)"),
        (&[("PKEXEC_UID", "1")], "another user (PKEXEC_UID)"),
        (&[("HOME", "relative")], "another user (HOME)"),
    ];
    for (environment, expected) in cases {
        let fixture = Fixture::new();
        let mut command = fixture.command();
        for (name, value) in *environment {
            command.env(name, value);
        }
        let output = command.output().unwrap();
        assert!(output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(expected),
            "{environment:?}"
        );
        assert!(!fixture.0.join("stoop").exists(), "{environment:?}");
    }
}

#[test]
fn unset_reporting_is_silent_outside_github_com() {
    let cases: &[&[(&str, &str)]] = &[
        &[],
        &[("CI", "true")],
        &[("SUDO_UID", "1")],
        &[
            ("ACT", "true"),
            ("GITHUB_ACTIONS", "true"),
            ("GITHUB_SERVER_URL", "https://github.com"),
        ],
        &[
            ("GITHUB_ACTIONS", "true"),
            ("GITHUB_SERVER_URL", "https://github.example"),
        ],
        &[
            ("GITHUB_ACTIONS", "true"),
            ("GITHUB_SERVER_URL", "https://example.ghe.com"),
        ],
    ];
    for values in cases {
        let fixture = Fixture::new();
        let mut command = fixture.command();
        command.env_remove("STOOP_REPORT");
        for (key, value) in *values {
            command.env(key, value);
        }
        let output = command.output().unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty(), "{values:?}");
        assert!(output.stdout.is_empty(), "{values:?}");
        assert!(!fixture.0.join("stoop").exists(), "{values:?}");
    }
}

#[test]
fn developer_and_unset_home_do_not_write() {
    let fixture = Fixture::new();
    let output = fixture.command().output().unwrap();
    assert!(output.status.success());
    assert!(!fixture.0.join("stoop").exists());
    let output = fixture.command().env_remove("HOME").output().unwrap();
    assert!(String::from_utf8_lossy(&output.stderr).contains("another user (HOME)"));
    assert!(!fixture.0.join("stoop").exists());
}

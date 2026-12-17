//! Managed sharing requires encryption. A plaintext relay must not reach the operated service.
#![cfg(unix)]

mod support;

use std::fs;
use std::path::PathBuf;
use support::ClearStoopEnv;

fn start(url: &str, name: &str) -> (i32, String, PathBuf) {
    let temp =
        std::env::temp_dir().join(format!("stoop-relay-hosted-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&temp);
    fs::create_dir_all(&temp).unwrap();
    let out = support::stoop()
        .args(["relay", "start", "--url", url])
        .clear_stoop_env()
        .env("PATH", "/usr/bin:/bin")
        .env("RUNNER_TEMP", &temp)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        temp,
    )
}

#[test]
fn a_stoop_served_origin_is_refused_and_nothing_is_started() {
    for (index, url) in [
        "https://metrics.stoop.build",
        "https://stoop.build",
        "https://Passes.Stoop.Build:443",
    ]
    .into_iter()
    .chain(option_env!("STOOP_MANAGED_PASSES_ORIGIN"))
    .enumerate()
    {
        let (code, stderr, temp) = start(url, &format!("hosted-{index}"));
        assert_eq!(code, 1, "{url}: {stderr}");
        assert!(
            stderr.contains("plaintext relay refused"),
            "{url}: {stderr}"
        );
        assert!(
            !temp.join("stoop").exists(),
            "{url}: the relay must not create its socket directory"
        );
        let _ = fs::remove_dir_all(temp);
    }
}

#[test]
fn sealed_start_rejects_invalid_key_without_exposing_it() {
    let temp = std::env::temp_dir().join(format!("stoop-sealed-key-{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp);
    fs::create_dir_all(&temp).unwrap();
    let invalid_key = "not-a-valid-managed-secret";
    let output = support::stoop()
        .args([
            "relay",
            "start",
            "--url",
            "http://127.0.0.1:43219",
            "--sealed",
        ])
        .clear_stoop_env()
        .env("RUNNER_TEMP", &temp)
        .env("STOOP_SECRET_KEY", invalid_key)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("invalid managed pass key"), "{stderr}");
    assert!(!stderr.contains(invalid_key));
    assert!(!temp.join("stoop").exists());
    let _ = fs::remove_dir_all(temp);
}

#[test]
fn sealed_url_override_refuses_remote_origins() {
    let output = support::stoop()
        .args([
            "relay",
            "start",
            "--url",
            "https://passes.example.org",
            "--sealed",
        ])
        .clear_stoop_env()
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("debug loopback origin"));
}

#[test]
fn another_invalid_origin_keeps_its_own_message() {
    // Control: the refusal above is about the host, not about every failure to start.
    let (code, stderr, temp) = start("https://passes.example.org/path", "invalid");
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains("invalid service origin"), "{stderr}");
    assert!(!stderr.contains("plaintext relay refused"), "{stderr}");
    let _ = fs::remove_dir_all(temp);
}

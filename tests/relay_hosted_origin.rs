//! Shared passes are never hosted by stoop: the relay refuses a stoop-served origin before it
//! starts anything, so no proof, path list or output object can be sent there.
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
    .enumerate()
    {
        let (code, stderr, temp) = start(url, &format!("hosted-{index}"));
        assert_eq!(code, 1, "{url}: {stderr}");
        assert!(
            stderr.contains("stoop does not host shared passes"),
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
fn another_invalid_origin_keeps_its_own_message() {
    // Control: the refusal above is about the host, not about every failure to start.
    let (code, stderr, temp) = start("https://passes.example.org/path", "invalid");
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains("invalid service origin"), "{stderr}");
    assert!(!stderr.contains("does not host"), "{stderr}");
    let _ = fs::remove_dir_all(temp);
}

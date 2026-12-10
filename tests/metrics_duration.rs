//! Recorded command durations through the CLI and, on supported Linux, the tracer.
#![cfg(unix)]

mod support;
#[allow(dead_code)]
#[path = "../src/trace/version.rs"]
mod tracer_version;

use serde_json::json;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Workspace(PathBuf);

impl Workspace {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "stoop-duration-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        support::git(&root, &["init", "-q"]);
        Self(root)
    }

    fn cli(&self, args: &[&str]) -> Output {
        let mut command = support::stoop();
        command
            .current_dir(&self.0)
            .env_clear()
            .env("PATH", "/usr/bin:/bin");
        support::preserve_observer(&mut command);
        if support::tracer_pinned() {
            command.env("STOOP_OBSERVER", "ptrace");
        }
        command.args(args).output().unwrap()
    }

    fn proof_file(&self, key: &str) -> PathBuf {
        self.0.join(".stoop/proofs").join(format!("{key}.json"))
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn checked(output: &Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn skip_line(output: &Output, key: &str) -> String {
    String::from_utf8_lossy(&output.stderr)
        .lines()
        .find(|line| line.starts_with(&format!("stoop: skip {key}:")))
        .unwrap_or_else(|| panic!("missing skip: {}", String::from_utf8_lossy(&output.stderr)))
        .to_owned()
}

fn proof_line(output: &Output, key: &str) -> String {
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find(|line| line.starts_with(&format!("{key}\t")))
        .unwrap_or_else(|| panic!("missing proof: {}", String::from_utf8_lossy(&output.stdout)))
        .to_owned()
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn duration_text(ms: u64) -> String {
    if ms < 1_000 {
        format!("{ms}ms")
    } else if ms < 60_000 {
        format!("{}s", ms / 1_000)
    } else if ms < 3_600_000 {
        format!("{}m {:02}s", ms / 60_000, ms / 1_000 % 60)
    } else {
        format!("{}h {:02}m", ms / 3_600_000, ms / 60_000 % 60)
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn traced_recording_is_timed_and_the_skip_and_listing_show_it() {
    let workspace = Workspace::new();
    let args = ["run", "--key", "timer", "--", "sh", "-c", "sleep 1"];
    let first = workspace.cli(&args);
    checked(&first);
    let path = workspace.proof_file("timer");
    let mut proof_file: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let duration = proof_file["proofs"][0]["duration_ms"].as_u64().unwrap();
    assert!(duration >= 1_000, "duration: {duration}ms");
    let expected = duration_text(duration);

    let second = workspace.cli(&args);
    checked(&second);
    let line = skip_line(&second, "timer");
    assert!(
        line.ends_with(&format!("; the recorded run took {expected}")),
        "{line}"
    );
    let listing = workspace.cli(&["ls"]);
    checked(&listing);
    let line = proof_line(&listing, "timer");
    assert!(line.ends_with(&format!("\ttook {expected}")), "{line}");

    // A fixed recorded value tests the exact displayed text independently of host scheduling.
    proof_file["proofs"][0]["duration_ms"] = 1_000.into();
    fs::write(&path, serde_json::to_vec(&proof_file).unwrap()).unwrap();
    let fixed = workspace.cli(&args);
    checked(&fixed);
    assert!(skip_line(&fixed, "timer").ends_with("; the recorded run took 1s"));
    let listing = workspace.cli(&["ls"]);
    checked(&listing);
    assert!(proof_line(&listing, "timer").ends_with("\ttook 1s"));
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
#[ignore = "removed in Z1"]
fn handwritten_legacy_proof_skips_without_a_duration_suffix() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let workspace = Workspace::new();
    let path = workspace.proof_file("manual");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let proof = json!({
        "v": tracer_version::PROOF_VERSION,
        "key": "manual",
        "proofs": [{
            "created": 4_000_000_000u64,
            "argv": ["sh", "-c", "exit 73"],
            "cwd": "",
            "provenance": {
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "tracer": "ptrace-seccomp",
                "version": tracer_version::TRACER_VERSION
            },
            "env": {"PATH": blake3::hash(b"/usr/bin:/bin").to_hex().to_string()},
            "env_relevance": {
                "reasons": {"PATH": "allowlisted"},
                "ignored": [],
                "complete": true,
                "mention_hash": blake3::hash(b"env-relevance-v2:false:sh -c exit 73 ").to_hex().to_string(),
                "hook_floor": [],
                "hook_enumeration_floor": false
            },
            "inputs": [],
            "outputs": [],
            "ignore": ["/proc", "/sys", "/dev", "/run", "/tmp", "/var/tmp", "/var/run",
                       "/etc/resolv.conf", "/etc/hosts", "/etc/hostname", "/etc/mtab", ".stoop"],
            "allow_network": false,
            "probes": {}
        }]
    });
    fs::write(&path, serde_json::to_vec(&proof).unwrap()).unwrap();
    let output = workspace.cli(&["run", "--key", "manual", "--", "sh", "-c", "exit 73"]);
    checked(&output);
    let line = skip_line(&output, "manual");
    assert!(line.ends_with("ms)"), "{line}");
    assert!(!line.contains("the recorded run took"), "{line}");
    let listing = workspace.cli(&["ls"]);
    checked(&listing);
    let line = proof_line(&listing, "manual");
    assert!(line.ends_with("\ttook ?"), "{line}");
}

#[test]
fn listing_formats_recorded_and_unknown_durations() {
    let workspace = Workspace::new();
    for (key, duration) in [
        ("unknown", None),
        ("millis", Some(999)),
        ("seconds", Some(1_999)),
        ("minutes", Some(61_999)),
        ("hours", Some(3_661_999)),
    ] {
        let path = workspace.proof_file(key);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut proof = json!({"created": 1, "argv": [], "env": {}, "inputs": []});
        if let Some(duration) = duration {
            proof["duration_ms"] = duration.into();
        }
        let file = json!({"v": tracer_version::PROOF_VERSION, "key": key, "proofs": [proof]});
        fs::write(path, serde_json::to_vec(&file).unwrap()).unwrap();
    }
    let listing = workspace.cli(&["ls"]);
    checked(&listing);
    for (key, expected) in [
        ("unknown", "?"),
        ("millis", "999ms"),
        ("seconds", "1s"),
        ("minutes", "1m 01s"),
        ("hours", "1h 01m"),
    ] {
        let line = proof_line(&listing, key);
        assert!(line.ends_with(&format!("\ttook {expected}")), "{line}");
    }
}

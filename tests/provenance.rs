#![cfg(unix)]
//! Proof portability must never cross incompatible tracing platforms.

mod support;

use std::fs;
use std::path::PathBuf;
use std::process::Output;
#[path = "../src/trace/version.rs"]
mod tracer_version;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);
const SCRIPT: &str = "printf x > marker";

struct Workspace(PathBuf);

impl Workspace {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "stoop-platform-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        support::git(&dir, &["init", "-q"]);
        Self(fs::canonicalize(dir).unwrap())
    }

    fn proof(&self, key: &str, provenance: Option<serde_json::Value>) -> PathBuf {
        let dir = self.0.join(".stoop/proofs");
        fs::create_dir_all(&dir).unwrap();
        let mut proof = serde_json::json!({
            "created": 4_000_000_000u64,
            "argv": ["sh", "-c", SCRIPT],
            "cwd": "",
            "scope": null,
            "env": {"PATH": blake3::hash(b"/usr/bin:/bin").to_hex().to_string()},
            "inputs": [],
            "outputs": [],
            "ignore": ["/proc", "/sys", "/dev", "/run", "/tmp", "/var/tmp", "/var/run",
                       "/etc/resolv.conf", "/etc/hosts", "/etc/hostname", "/etc/mtab", ".stoop"],
            "allow_network": false,
            "probes": {}
        });
        let version = if provenance.is_some() {
            tracer_version::PROOF_VERSION
        } else {
            1
        };
        if let Some(provenance) = provenance {
            let mention = format!("env-relevance-v2:false:sh -c {SCRIPT} ");
            proof["env_relevance"] = serde_json::json!({
                "reasons": {"PATH": "allowlisted"},
                "ignored": [],
                "complete": true,
                "mention_hash": blake3::hash(mention.as_bytes()).to_hex().to_string(),
                "full_environment": false,
                "hook_floor": [],
                "hook_enumeration_floor": false
            });
            proof["env_learned"] = serde_json::json!([]);
            proof["provenance"] = provenance;
        }
        let file = dir.join(format!("{key}.json"));
        fs::write(
            &file,
            serde_json::to_vec(&serde_json::json!({"v": version, "key": key, "proofs": [proof]}))
                .unwrap(),
        )
        .unwrap();
        file
    }

    fn stoop(&self, args: &[&str]) -> Output {
        let mut command = support::stoop();
        command
            .current_dir(&self.0)
            .env_clear()
            .env("PATH", "/usr/bin:/bin");
        support::preserve_observer(&mut command);
        command.args(args).output().unwrap()
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn current() -> serde_json::Value {
    serde_json::json!({
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "tracer": "ptrace-seccomp",
        "version": 15
    })
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn overlay_only_rejects_a_tracer_proof_as_changed_provenance() {
    let w = Workspace::new();
    w.proof("spike", Some(current()));
    let result = w.stoop(&[
        "explain",
        "--observer",
        "overlay",
        "--key",
        "spike",
        "--",
        "sh",
        "-c",
        SCRIPT,
    ]);
    assert_eq!(result.status.code(), Some(1), "{}", stderr(&result));
    assert!(
        stderr(&result).contains("provenance changed"),
        "{}",
        stderr(&result)
    );
    assert!(!w.0.join("marker").exists());
}

#[test]
fn old_tracer_proof_is_replaced_by_reusable_overlay_proof() {
    let w = Workspace::new();
    let proof_path = w.proof("spike", Some(current()));
    let old_proof = fs::read(&proof_path).unwrap();
    let args = [
        "run",
        "--observer",
        "overlay",
        "--key",
        "spike",
        "--",
        "sh",
        "-c",
        SCRIPT,
    ];

    let first = w.stoop(&args);
    let first_error = stderr(&first);
    print!("{first_error}");
    assert!(first.status.success(), "{first_error}");
    assert!(
        first_error.contains("stoop: run spike: provenance changed"),
        "{first_error}"
    );
    assert!(first_error.contains("stoop: recorded "), "{first_error}");
    assert_eq!(fs::read(w.0.join("marker")).unwrap(), b"x");

    let new_proof = fs::read(&proof_path).unwrap();
    assert_ne!(new_proof, old_proof);
    let document: serde_json::Value = serde_json::from_slice(&new_proof).unwrap();
    let provenance = &document["proofs"][0]["provenance"];
    assert!(
        provenance["tracer"]
            .as_str()
            .is_some_and(|tracer| tracer.starts_with("overlay-")),
        "{provenance}"
    );
    assert_eq!(provenance["version"], tracer_version::OVERLAY_VERSION);
    assert_eq!(provenance["contract"], 2);

    let second = w.stoop(&args);
    let second_error = stderr(&second);
    assert!(second.status.success(), "{second_error}");
    assert!(
        second_error.contains("stoop: skip spike:"),
        "{second_error}"
    );
    assert_eq!(fs::read(&proof_path).unwrap(), new_proof);
}
#[test]
fn ls_identifies_platforms_and_old_proofs() {
    let w = Workspace::new();
    w.proof("current", Some(current()));
    w.proof("legacy", None);
    let out = w.stoop(&["ls"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains(std::env::consts::OS), "{text}");
    assert!(text.contains(std::env::consts::ARCH), "{text}");
    assert!(text.contains("ptrace-seccomp"), "{text}");
    assert!(!text.contains("legacy"), "{text}");
}

//! `stoop store pack` hands over the proofs that ran long enough together with the logs and
//! outputs they name. The bundles are read through the store the proofs were recorded with: the
//! packed copy is another proof store, and the outputs store refuses to be read through it.
#![cfg(unix)]

mod support;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Workspace {
    base: PathBuf,
    root: PathBuf,
}

impl Workspace {
    fn new() -> Self {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("stoop-pack-e2e-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("work");
        fs::create_dir_all(&root).unwrap();
        Self { base, root }
    }

    fn stoop(&self) -> Command {
        let mut command = support::stoop();
        command
            .current_dir(&self.root)
            .env("STOOP_LEARN_VOLATILE", "0")
            .env("STOOP_REPORT", "off")
            .env_remove("GITHUB_ACTIONS")
            .env_remove("CI")
            .env_remove("STOOP_STORE")
            .env_remove("STOOP_OUTPUTS_STORE")
            .env_remove("STOOP_OUTPUTS_RELAY")
            .env_remove("STOOP_NO_OUTPUTS");
        command
    }

    fn record(&self, key: &str, script: &str) {
        let out = self
            .stoop()
            .args(["run", "--key", key, "--", "sh", "-c", script])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", text(&out));
    }

    fn pack(&self, into: &Path, extra: &[&str]) -> Output {
        self.stoop()
            .args(["store", "pack", "--store", ".stoop", "--into"])
            .arg(into)
            .args(extra)
            .output()
            .unwrap()
    }

    /// The content digest of every bundle the stores can supply.
    fn listed(&self) -> Vec<String> {
        let out = self
            .stoop()
            .args(["outputs", "list", "--store", ".stoop"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", text(&out));
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|line| line.split('\t').next().unwrap().to_owned())
            .collect()
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn names(dir: &Path) -> Vec<String> {
    let mut found: Vec<String> = fs::read_dir(dir)
        .map(|entries| {
            entries
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    found.sort();
    found
}

#[test]
fn a_pack_carries_the_log_a_proof_names_and_refuses_to_read_it_through_the_copy() {
    let work = Workspace::new();
    work.record("build", "echo compiled 12 crates");
    let listed = work.listed();
    assert_eq!(listed.len(), 1, "{listed:?}");

    let into = work.base.join("payload");
    let out = work.pack(&into, &["--min-seconds", "0", "--max-bytes", "1048576"]);
    let report = text(&out);
    assert!(out.status.success(), "{report}");
    assert!(
        report.contains("packed 1 proofs under 1 commands"),
        "{report}"
    );
    assert!(report.contains("packed 1 bundles"), "{report}");
    assert_eq!(names(&into), ["bundles", "proofs"]);
    assert_eq!(names(&into.join("bundles")), listed);

    // The bundle is the object the store holds, byte for byte.
    let proof: serde_json::Value =
        serde_json::from_slice(&fs::read(work.root.join(".stoop/proofs/build.json")).unwrap())
            .unwrap();
    let object = proof["proofs"][0]["log"]["object"].as_str().unwrap();
    let stored = work
        .root
        .join(".stoop/outputs/v1/objects")
        .join(&object[..2])
        .join(&object[2..]);
    let packed = into
        .join("bundles")
        .join(&listed[0])
        .join("objects")
        .join(&object[..2])
        .join(&object[2..]);
    assert_eq!(fs::read(&packed).unwrap(), fs::read(&stored).unwrap());

    // The control: the packed copy is not the store the outputs belong to.
    let through_copy = work
        .stoop()
        .args(["outputs", "list", "--store"])
        .arg(&into)
        .args(["--outputs-store", ".stoop/outputs"])
        .output()
        .unwrap();
    assert!(!through_copy.status.success());
    assert!(
        text(&through_copy).contains("another proof store"),
        "{}",
        text(&through_copy)
    );
}

#[test]
fn a_pack_leaves_out_a_bundle_over_its_budget_and_still_packs_the_proofs() {
    let work = Workspace::new();
    work.record("build", "echo compiled 12 crates");
    let into = work.base.join("payload");
    let out = work.pack(&into, &["--min-seconds", "0", "--max-bytes", "1"]);
    let report = text(&out);
    assert!(out.status.success(), "{report}");
    assert!(
        report.contains("packed 1 proofs under 1 commands"),
        "{report}"
    );
    assert!(
        report.contains("packed 0 bundles (0 bytes); left out 1"),
        "{report}"
    );
    assert!(!into.join("bundles").exists(), "{report}");
    assert!(into.join("proofs/build.json").is_file());
}

#[test]
fn a_pack_of_proofs_that_ran_too_briefly_holds_nothing() {
    let work = Workspace::new();
    work.record("build", "echo compiled 12 crates");
    let into = work.base.join("payload");
    let out = work.pack(&into, &["--min-seconds", "3600"]);
    let report = text(&out);
    assert!(out.status.success(), "{report}");
    assert!(report.contains("packed 0 proofs"), "{report}");
    assert!(!report.contains("bundles"), "{report}");
    assert!(!into.join("bundles").exists());
}

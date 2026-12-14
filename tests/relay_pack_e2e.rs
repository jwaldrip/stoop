//! `stoop store pack` hands over eligible proofs of any duration together with the logs and
//! outputs they name. The bundles are read through the store the proofs were recorded with: the
//! packed copy is another proof store, and the outputs store refuses to be read through it.
#![cfg(unix)]

#[path = "common/proof_digest.rs"]
mod digest_model;
use digest_model::model_proof_digest as proof_digest;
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

fn read_proof_file(path: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn write_proof_file(path: &Path, value: &serde_json::Value) {
    fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}

#[test]
fn help_documents_selected_store_pack() {
    let work = Workspace::new();
    let out = work.stoop().arg("--help").output().unwrap();
    assert!(out.status.success(), "{}", text(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("store pack --key KEY --proof DIGEST"),
        "{stdout}"
    );
}

#[test]
fn default_minimum_packs_unmeasured_and_instant_proofs_and_manual_filter_remains() {
    let work = Workspace::new();
    work.record("instant", "echo instant");
    work.record("unmeasured", "echo unmeasured");

    let instant_path = work.root.join(".stoop/proofs/instant.json");
    let mut instant_json = read_proof_file(&instant_path);
    instant_json["proofs"][0]["duration_ms"] = serde_json::json!(0);
    write_proof_file(&instant_path, &instant_json);

    let unmeasured_path = work.root.join(".stoop/proofs/unmeasured.json");
    let mut unmeasured_json = read_proof_file(&unmeasured_path);
    unmeasured_json["proofs"][0]
        .as_object_mut()
        .unwrap()
        .remove("duration_ms");
    write_proof_file(&unmeasured_path, &unmeasured_json);

    let into = work.base.join("default-zero");
    let out = work.pack(&into, &[]);
    let report = text(&out);
    assert!(out.status.success(), "{report}");
    assert!(
        report.contains("packed 2 proofs under 2 commands; left out 0 shorter than 0 s"),
        "{report}"
    );
    assert!(into.join("proofs/instant.json").is_file());
    assert!(into.join("proofs/unmeasured.json").is_file());

    let manual = work.base.join("manual-filtered");
    let filtered = work.pack(&manual, &["--min-seconds", "1"]);
    let filtered_report = text(&filtered);
    assert!(filtered.status.success(), "{filtered_report}");
    assert!(
        filtered_report.contains("packed 0 proofs under 0 commands; left out 2 shorter than 1 s"),
        "{filtered_report}"
    );
    assert!(!manual.exists());

    for (key, json_val) in [("instant", &instant_json), ("unmeasured", &unmeasured_json)] {
        let digest = proof_digest(&json_val["proofs"][0]);
        let selected_into = work.base.join(format!("selected-{key}"));
        let selected_out = work.pack(&selected_into, &["--key", key, "--proof", &digest]);
        let selected_report = text(&selected_out);
        assert!(selected_out.status.success(), "{selected_report}");
        assert!(
            selected_report.contains("packed 1 proofs under 1 commands"),
            "{selected_report}"
        );
        assert!(selected_into.join(format!("proofs/{key}.json")).is_file());
    }
}

#[test]
fn selected_pack_carries_complete_log_and_outputs_without_history() {
    let work = Workspace::new();
    fs::write(work.root.join("in.txt"), "v1").unwrap();
    let first = work
        .stoop()
        .args([
            "run",
            "--key",
            "build",
            "--restore",
            "out",
            "--",
            "sh",
            "-c",
            "cat in.txt >/dev/null; mkdir -p out; echo v1 > out/art.txt; echo log v1",
        ])
        .output()
        .unwrap();
    assert!(first.status.success(), "{}", text(&first));
    assert!(
        text(&first).contains("stored 2 outputs"),
        "{}",
        text(&first)
    );
    // Each capture starts with an absent root. Change the size as well as the
    // contents so this cannot trip the same-second metadata refusal.
    fs::remove_dir_all(work.root.join("out")).unwrap();
    fs::write(work.root.join("in.txt"), "version two").unwrap();
    let second = work
        .stoop()
        .args([
            "run",
            "--key",
            "build",
            "--restore",
            "out",
            "--",
            "sh",
            "-c",
            "cat in.txt >/dev/null; mkdir -p out; echo v2 > out/art.txt; echo log v2",
        ])
        .output()
        .unwrap();
    assert!(second.status.success(), "{}", text(&second));
    assert!(
        text(&second).contains("stored 2 outputs"),
        "{}",
        text(&second)
    );

    work.record("other", "echo unrelated");

    let stored = read_proof_file(&work.root.join(".stoop/proofs/build.json"));
    assert_eq!(stored["proofs"].as_array().unwrap().len(), 2);
    let newest_digest = proof_digest(&stored["proofs"][0]);

    let into = work.base.join("selected-complete");
    let out = work.pack(
        &into,
        &[
            "--key",
            "build",
            "--proof",
            &newest_digest,
            "--outputs-store",
            ".stoop/outputs",
            "--max-bytes",
            "1048576",
        ],
    );
    let report = text(&out);
    assert!(out.status.success(), "{report}");
    assert!(
        report.contains("packed 1 proofs under 1 commands"),
        "{report}"
    );
    assert!(report.contains("packed 2 bundles"), "{report}");
    assert!(report.contains("left out 0"), "{report}");
    assert_eq!(names(&into.join("proofs")), ["build.json"]);

    let packed = read_proof_file(&into.join("proofs/build.json"));
    assert_eq!(packed["proofs"].as_array().unwrap().len(), 1);
    assert_eq!(proof_digest(&packed["proofs"][0]), newest_digest);
    assert_eq!(names(&into.join("bundles")).len(), 2);
}

#[test]
fn selected_pack_handles_mismatches_sanitized_collisions_and_cli_validation() {
    let work = Workspace::new();
    work.record("a/b", "echo slash key");

    let stored = read_proof_file(&work.root.join(".stoop/proofs/a_b.json"));
    let digest = proof_digest(&stored["proofs"][0]);

    // Sanitized filename collision (`a:b` -> `a_b.json`) must not match `a/b`.
    let collision_into = work.base.join("collision");
    let collision = work.pack(&collision_into, &["--key", "a:b", "--proof", &digest]);
    assert!(collision.status.success(), "{}", text(&collision));
    assert!(text(&collision).contains("packed 0 proofs under 0 commands"));
    assert!(!collision_into.exists());

    // Wrong digest under exact key must not match.
    let mismatch_into = work.base.join("mismatch");
    let wrong_digest = format!("p-{}", "0".repeat(32));
    let mismatch = work.pack(&mismatch_into, &["--key", "a/b", "--proof", &wrong_digest]);
    assert!(mismatch.status.success(), "{}", text(&mismatch));
    assert!(text(&mismatch).contains("packed 0 proofs under 0 commands"));
    assert!(!mismatch_into.exists());

    // Argument validation failures must exit 2 and create nothing.
    for (label, args) in [
        ("key-only", vec!["--key", "a/b"]),
        ("proof-only", vec!["--proof", &digest]),
        ("empty-key", vec!["--key", "", "--proof", &digest]),
        (
            "bad-proof-64",
            vec!["--key", "a/b", "--proof", &"a".repeat(64)],
        ),
        (
            "bad-proof-upper",
            vec!["--key", "a/b", "--proof", &format!("p-{}", "A".repeat(32))],
        ),
        ("min-plus", vec!["--min-seconds", "+1"]),
        ("min-neg", vec!["--min-seconds", "-1"]),
        (
            "min-overflow",
            vec!["--min-seconds", "18446744073709551615"],
        ),
        ("max-plus", vec!["--max-bytes", "+1"]),
        ("max-non-digit", vec!["--max-bytes", "10M"]),
    ] {
        let dir = work.base.join(format!("bad-{label}"));
        let out = work.pack(&dir, &args);
        assert_eq!(out.status.code(), Some(2), "{label}: {}", text(&out));
        assert!(!dir.exists(), "{label}");
    }
}

#[test]
fn missing_config_replays_from_a_cold_store_until_it_appears_even_outside_git() {
    let work = Workspace::new();
    support::git(&work.root, &["init", "-q"]);
    let script = "cat .npmrc >/dev/null 2>&1 || :";
    work.record("check", script);
    let store = work.root.join(".stoop");
    let stored = read_proof_file(&store.join("proofs/check.json"));
    let proof = &stored["proofs"][0];
    assert!(proof["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["path"] == ".npmrc" && i["id"] == "n"));
    let payload = work.base.join("payload");
    let packed = work.pack(
        &payload,
        &["--key", "check", "--proof", &proof_digest(proof)],
    );
    assert!(packed.status.success(), "{}", text(&packed));
    assert!(
        text(&packed).contains("packed 1 proofs"),
        "{}",
        text(&packed)
    );

    fs::rename(&store, work.base.join("old")).unwrap();
    let merge = work
        .stoop()
        .args([
            "store", "merge", "--store", ".stoop", "--key", "check", "--from",
        ])
        .arg(payload)
        .output()
        .unwrap();
    assert!(merge.status.success(), "{}", text(&merge));
    let run = || {
        work.stoop()
            .args(["run", "--key", "check", "--", "sh", "-c", script])
            .output()
            .unwrap()
    };
    let replay = run();
    assert!(replay.status.success(), "{}", text(&replay));
    assert!(
        text(&replay).contains("stoop: skip check:"),
        "{}",
        text(&replay)
    );

    fs::write(
        work.root.join(".npmrc"),
        "registry=https://example.invalid/",
    )
    .unwrap();
    let changed = run();
    assert!(changed.status.success(), "{}", text(&changed));
    assert!(
        text(&changed).contains("stoop: run check:"),
        "{}",
        text(&changed)
    );
    assert!(text(&changed).contains("appeared"), "{}", text(&changed));
}

#[test]
fn protected_reads_travel_by_fingerprint_and_changes_force_execution() {
    for mode in ["tracked", "untracked", "ignored", "nested"] {
        let work = Workspace::new();
        support::git(&work.root, &["init", "-q"]);
        let rel = if mode == "nested" {
            "temp/.env.test"
        } else {
            ".npmrc"
        };
        fs::create_dir(work.root.join("temp")).unwrap();
        fs::write(
            work.root.join(".gitignore"),
            if mode == "ignored" { rel } else { "" },
        )
        .unwrap();
        support::git(&work.root, &["add", ".gitignore"]);
        let file = work.root.join(rel);
        fs::write(&file, "private fixture number one").unwrap();
        if mode == "tracked" {
            support::git(&work.root, &["add", "-f", "--", rel]);
        }
        let script = format!("cat {rel} >/dev/null");
        let run = || {
            work.stoop()
                .args(["run", "--key", "check", "--", "sh", "-c", &script])
                .output()
                .unwrap()
        };
        work.record("check", &script);
        let store = work.root.join(".stoop");
        let stored = read_proof_file(&store.join("proofs/check.json"));
        let proof = &stored["proofs"][0];
        let into = work.base.join("payload");
        let out = work.pack(&into, &["--key", "check", "--proof", &proof_digest(proof)]);
        assert!(
            out.status.success() && text(&out).contains("packed 1 proofs"),
            "{mode}: {}",
            text(&out)
        );
        let packed = fs::read_to_string(into.join("proofs/check.json")).unwrap();
        assert!(!packed.contains("private fixture number one"));
        assert!(!text(&out).contains(rel));
        fs::rename(&store, work.base.join("old")).unwrap();
        let merge = work
            .stoop()
            .args([
                "store", "merge", "--store", ".stoop", "--key", "check", "--from",
            ])
            .arg(&into)
            .output()
            .unwrap();
        assert!(merge.status.success(), "{}", text(&merge));
        let same = run();
        assert!(
            same.status.success() && text(&same).contains("stoop: skip check:"),
            "{mode}: {}",
            text(&same)
        );
        fs::write(file, "private fixture number two").unwrap();
        let changed = run();
        assert!(
            changed.status.success() && text(&changed).contains("stoop: run check:"),
            "{mode}: {}",
            text(&changed)
        );
    }
}

#[test]
fn salted_protected_input_has_no_plain_hash_and_still_matches_a_cold_lookup() {
    let work = Workspace::new();
    let bytes = b"test-only input fixture";
    fs::write(work.root.join(".env.fixture"), bytes).unwrap();
    let run = |salt: &str| {
        work.stoop()
            .env("STOOP_ENV_SALT", salt)
            .args([
                "run",
                "--key",
                "salted",
                "--",
                "sh",
                "-c",
                "cat .env.fixture >/dev/null",
            ])
            .output()
            .unwrap()
    };
    let first = run("fixture salt");
    assert!(first.status.success() && text(&first).contains("stoop: recorded "));
    let data = fs::read_to_string(work.root.join(".stoop/proofs/salted.json")).unwrap();
    assert!(!data.contains("fixture salt") && !data.contains("test-only input fixture"));
    assert!(!data.contains(blake3::hash(bytes).to_hex().as_str()));
    assert!(text(&run("fixture salt")).contains("stoop: skip salted:"));
    assert!(text(&run("different salt")).contains("stoop: run salted:"));
    assert!(text(&run("")).contains("stoop: run salted:"));
}

#[test]
fn secret_environment_values_are_compared_without_publishing_them() {
    let work = Workspace::new();
    let run = |value: Option<&str>| {
        let mut command = work.stoop();
        command.env_remove("MY_TEST_SECRET_TOKEN");
        if let Some(value) = value {
            command.env("MY_TEST_SECRET_TOKEN", value);
        }
        command
            .args([
                "run",
                "--key",
                "secret-env",
                "--",
                "sh",
                "-c",
                "test -n \"$MY_TEST_SECRET_TOKEN\" || :",
            ])
            .output()
            .unwrap()
    };
    let value = "private-environment-fixture";
    let first = run(Some(value));
    assert!(first.status.success() && text(&first).contains("stoop: recorded "));
    let into = work.base.join("payload");
    let out = work.pack(&into, &[]);
    assert!(
        out.status.success() && text(&out).contains("packed 1 proofs"),
        "{}",
        text(&out)
    );
    let packed = fs::read_to_string(into.join("proofs/secret-env.json")).unwrap();
    assert!(!packed.contains(value) && !text(&out).contains(value));
    assert!(text(&run(Some(value))).contains("stoop: skip secret-env:"));
    assert!(text(&run(Some("another-environment-fixture"))).contains("stoop: run secret-env:"));
    assert!(text(&run(None)).contains("stoop: run secret-env:"));
    assert!(text(&run(Some("newly-set-environment-fixture"))).contains("stoop: run secret-env:"));
}

#[test]
fn secret_guard_refusals_report_path_vs_text_counts_without_leaking_names_or_paths() {
    let work = Workspace::new();
    let token_val = "verysecret_token_value_123456";
    let token_out = work
        .stoop()
        .env("MY_TEST_SECRET_TOKEN", token_val)
        .args([
            "run",
            "--key",
            "text-leak",
            "--",
            "sh",
            "-c",
            "printf '%s\\n' \"$MY_TEST_SECRET_TOKEN\" >/dev/null",
        ])
        .output()
        .unwrap();
    assert!(token_out.status.success(), "{}", text(&token_out));

    // Embed the secret value directly in a recorded proof's argv so the proof scanner rejects it.
    let text_file = work.root.join(".stoop/proofs/text-leak.json");
    let mut text_json = read_proof_file(&text_file);
    text_json["proofs"][0]["argv"] = serde_json::json!(["deploy", token_val]);
    write_proof_file(&text_file, &text_json);
    let text_digest = proof_digest(&text_json["proofs"][0]);

    let path_out = work
        .stoop()
        .args([
            "run",
            "--key",
            "path-leak",
            "--",
            "sh",
            "-c",
            "printf 'fixture' > .env",
        ])
        .output()
        .unwrap();
    assert!(path_out.status.success(), "{}", text(&path_out));
    let path_json = read_proof_file(&work.root.join(".stoop/proofs/path-leak.json"));
    let path_digest = proof_digest(&path_json["proofs"][0]);

    let into_bulk = work.base.join("guard-bulk");
    let bulk_out = work
        .stoop()
        .env("MY_TEST_SECRET_TOKEN", token_val)
        .args(["store", "pack", "--store", ".stoop", "--into"])
        .arg(&into_bulk)
        .output()
        .unwrap();
    let bulk_report = text(&bulk_out);
    assert!(bulk_out.status.success(), "{bulk_report}");
    assert!(
        bulk_report.contains("packed 0 proofs under 0 commands; left out 0 shorter than 0 s and 2 the secret guard refused (1 path, 1 text)"),
        "{bulk_report}"
    );
    assert!(
        !bulk_report.contains("MY_TEST_SECRET_TOKEN"),
        "{bulk_report}"
    );
    assert!(!bulk_report.contains(token_val), "{bulk_report}");
    assert!(!bulk_report.contains(".env"), "{bulk_report}");
    assert!(!into_bulk.exists());

    let into_text = work.base.join("guard-text");
    let text_sel = work
        .stoop()
        .env("MY_TEST_SECRET_TOKEN", token_val)
        .args(["store", "pack", "--store", ".stoop", "--into"])
        .arg(&into_text)
        .args(["--key", "text-leak", "--proof", &text_digest])
        .output()
        .unwrap();
    let text_report = text(&text_sel);
    assert!(text_sel.status.success(), "{text_report}");
    assert!(
        text_report.contains("1 the secret guard refused (0 path, 1 text)"),
        "{text_report}"
    );
    assert!(
        !text_report.contains("MY_TEST_SECRET_TOKEN"),
        "{text_report}"
    );
    assert!(!text_report.contains(token_val), "{text_report}");
    assert!(!into_text.exists());

    let into_path = work.base.join("guard-path");
    let path_sel = work.pack(&into_path, &["--key", "path-leak", "--proof", &path_digest]);
    let path_report = text(&path_sel);
    assert!(path_sel.status.success(), "{path_report}");
    assert!(
        path_report.contains("1 the secret guard refused (1 path, 0 text)"),
        "{path_report}"
    );
    assert!(!path_report.contains(".env"), "{path_report}");
    assert!(!into_path.exists());
}

#[test]
fn selected_pack_fails_and_cleans_staging_on_missing_bundle_or_budget_overflow() {
    let work = Workspace::new();
    let out = work
        .stoop()
        .args([
            "run",
            "--key",
            "build",
            "--restore",
            "out",
            "--",
            "sh",
            "-c",
            "mkdir -p out; echo payload > out/art.txt; echo compiled",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));

    let stored = read_proof_file(&work.root.join(".stoop/proofs/build.json"));
    let proof = &stored["proofs"][0];
    let digest = proof_digest(proof);

    // Tight --max-bytes must fail in selected mode and remove the staging directory.
    let over_budget = work.base.join("over-budget");
    let over = work.pack(
        &over_budget,
        &[
            "--key",
            "build",
            "--proof",
            &digest,
            "--outputs-store",
            ".stoop/outputs",
            "--max-bytes",
            "1",
        ],
    );
    assert!(!over.status.success(), "{}", text(&over));
    assert!(!text(&over).contains("packed 1 proofs"), "{}", text(&over));
    assert!(!over_budget.exists(), "failed staging was not cleaned");

    // Deleting the named log object must fail and clean staging.
    let log_obj = proof["log"]["object"].as_str().unwrap();
    let log_path = work
        .root
        .join(".stoop/outputs/v1/objects")
        .join(&log_obj[..2])
        .join(&log_obj[2..]);
    let saved_log = fs::read(&log_path).unwrap();
    fs::remove_file(&log_path).unwrap();

    let missing_log = work.base.join("missing-log");
    let missing_log_out = work.pack(
        &missing_log,
        &[
            "--key",
            "build",
            "--proof",
            &digest,
            "--outputs-store",
            ".stoop/outputs",
        ],
    );
    assert!(
        !missing_log_out.status.success(),
        "{}",
        text(&missing_log_out)
    );
    assert!(!text(&missing_log_out).contains("packed 1 proofs"));
    assert!(!missing_log.exists(), "failed staging was not cleaned");
    fs::write(&log_path, saved_log).unwrap();

    // Deleting the named manifest must fail and clean staging.
    let manifest_hash = proof["restore"]["manifest"]
        .as_str()
        .unwrap()
        .strip_prefix("m-")
        .unwrap();
    let manifest_path = work
        .root
        .join(".stoop/outputs/v1/manifests")
        .join(&manifest_hash[..2])
        .join(format!("{}.json", &manifest_hash[2..]));
    fs::remove_file(&manifest_path).unwrap();

    let missing_manifest = work.base.join("missing-manifest");
    let missing_manifest_out = work.pack(
        &missing_manifest,
        &[
            "--key",
            "build",
            "--proof",
            &digest,
            "--outputs-store",
            ".stoop/outputs",
        ],
    );
    assert!(
        !missing_manifest_out.status.success(),
        "{}",
        text(&missing_manifest_out)
    );
    assert!(!missing_manifest.exists(), "failed staging was not cleaned");
}

#[test]
fn duration_change_or_other_matching_proof_cannot_substitute_wrong_log() {
    let work = Workspace::new();
    work.record("alpha", "echo alpha log");
    work.record("beta", "echo beta log");

    let alpha_path = work.root.join(".stoop/proofs/alpha.json");
    let mut alpha_json = read_proof_file(&alpha_path);
    let beta_json = read_proof_file(&work.root.join(".stoop/proofs/beta.json"));

    // Construct two records of the same command. Only the log and duration
    // differ; separate shell bodies also change environment relevance.
    let newest = alpha_json["proofs"][0].clone();
    let mut older = newest.clone();
    older["log"] = beta_json["proofs"][0]["log"].clone();
    assert_ne!(newest["log"]["object"], older["log"]["object"]);
    older["duration_ms"] = serde_json::json!(90_000);
    let digest = proof_digest(&newest);
    assert_eq!(proof_digest(&older), digest);

    let mut newest_short = newest.clone();
    newest_short["duration_ms"] = serde_json::json!(100);
    alpha_json["proofs"] = serde_json::json!([newest_short, older]);
    write_proof_file(&alpha_path, &alpha_json);

    let into = work.base.join("selected-alpha");
    let out = work.pack(
        &into,
        &[
            "--key",
            "alpha",
            "--proof",
            &digest,
            "--outputs-store",
            ".stoop/outputs",
        ],
    );
    assert!(out.status.success(), "{}", text(&out));
    let packed = read_proof_file(&into.join("proofs/alpha.json"));
    assert_eq!(packed["proofs"].as_array().unwrap().len(), 1);
    assert_eq!(
        packed["proofs"][0]["log"]["object"],
        newest["log"]["object"]
    );

    // Explicit --min-seconds rejects the newest entry; the older 90s entry must not substitute.
    let filtered_into = work.base.join("filtered-alpha");
    let filtered = work.pack(
        &filtered_into,
        &["--key", "alpha", "--proof", &digest, "--min-seconds", "60"],
    );
    assert!(filtered.status.success(), "{}", text(&filtered));
    assert!(text(&filtered).contains("packed 0 proofs under 0 commands"));
    assert!(!filtered_into.exists());
}

#[test]
fn pack_refuses_untrusted_symlink_proof_file() {
    let work = Workspace::new();
    work.record("build", "echo ok");
    let proof_path = work.root.join(".stoop/proofs/build.json");
    let stored = read_proof_file(&proof_path);
    let digest = proof_digest(&stored["proofs"][0]);
    let target = work.base.join("outside.json");
    fs::copy(&proof_path, &target).unwrap();
    fs::remove_file(&proof_path).unwrap();
    std::os::unix::fs::symlink(&target, &proof_path).unwrap();

    let into_sel = work.base.join("symlink-sel");
    let sel_out = work.pack(&into_sel, &["--key", "build", "--proof", &digest]);
    assert!(!sel_out.status.success(), "{}", text(&sel_out));
    assert!(!into_sel.exists());

    let into_bulk = work.base.join("symlink-bulk");
    let bulk_out = work.pack(&into_bulk, &[]);
    assert!(!bulk_out.status.success(), "{}", text(&bulk_out));
    assert!(!into_bulk.exists());
}

/// Names the tests plant. None of them, nor any piece of one, may come back in what pack prints.
const PLANTED: [&str; 6] = [
    "zzprivate",
    "zzcreds",
    "zzmaterial",
    ".env",
    ".pem",
    "zzdir",
];

fn assert_names_absent(report: &str) {
    for name in PLANTED {
        assert!(!report.contains(name), "{name} leaked: {report}");
    }
}

fn guard_line(report: &str) -> Option<&str> {
    report
        .lines()
        .find_map(|line| line.strip_prefix("stoop: guard path refusals: "))
}

/// A workspace holding one recorded command, and what packing that command's proof printed.
/// Each scenario has its own workspace: an observer may report more reads than a command makes
/// (the macOS runners do), so a protected file planted for one scenario must not exist for another.
fn guard_scenario(tracked_file: bool, key: &str, script: &str) -> (Workspace, String) {
    let work = Workspace::new();
    support::git(&work.root, &["init", "-q"]);
    if tracked_file {
        fs::create_dir(work.root.join("zzdir")).unwrap();
        fs::write(work.root.join("zzdir/credentials-zzcreds.yml"), "tracked\n").unwrap();
        support::git(&work.root, &["add", "--", "zzdir/credentials-zzcreds.yml"]);
    }
    work.record(key, script);
    let stored = read_proof_file(&work.root.join(format!(".stoop/proofs/{key}.json")));
    let into = work.base.join("selected");
    let out = work.pack(
        &into,
        &["--key", key, "--proof", &proof_digest(&stored["proofs"][0])],
    );
    assert!(out.status.success(), "{}", text(&out));
    let report = text(&out);
    assert_names_absent(&report);
    (work, report)
}

#[test]
fn guard_counts_tell_how_each_proof_held_a_protected_name_without_naming_it() {
    for (tracked, key, cmd) in [
        (false, "absent", "cat .env.zzprivate >/dev/null 2>&1 || :"),
        (
            true,
            "tracked",
            "cat zzdir/credentials-zzcreds.yml >/dev/null",
        ),
    ] {
        let (_work, report) = guard_scenario(tracked, key, cmd);
        assert!(report.contains("packed 1 proofs"), "{report}");
        assert_eq!(guard_line(&report), None);
    }

    // A write of a protected-looking output.
    let (_work, written) = guard_scenario(
        false,
        "written",
        "mkdir -p zzdir/out; printf x > zzdir/out/zzmaterial.pem",
    );
    assert_eq!(
        guard_line(&written),
        Some("output/key-material=1"),
        "{written}"
    );
}

#[test]
fn the_whole_store_adds_the_counts_of_every_refused_proof() {
    let work = Workspace::new();
    support::git(&work.root, &["init", "-q"]);
    fs::create_dir(work.root.join("zzdir")).unwrap();
    fs::write(work.root.join("zzdir/credentials-zzcreds.yml"), "tracked\n").unwrap();
    support::git(&work.root, &["add", "--", "zzdir/credentials-zzcreds.yml"]);
    work.record("absent", "cat .env.zzprivate >/dev/null 2>&1 || :");
    work.record("tracked", "cat zzdir/credentials-zzcreds.yml >/dev/null");
    work.record(
        "written",
        "mkdir -p zzdir/out; printf x > zzdir/out/zzmaterial.pem",
    );

    let into = work.base.join("bulk");
    let bulk = work.pack(&into, &["--min-seconds", "0"]);
    let report = text(&bulk);
    assert!(bulk.status.success(), "{report}");
    assert!(
        report.contains("packed 2 proofs under 2 commands"),
        "{report}"
    );
    assert!(
        report.contains("1 the secret guard refused (1 path, 0 text)"),
        "{report}"
    );
    assert_eq!(guard_line(&report), Some("output/key-material=1"));
    assert!(!into.join("proofs/written.json").exists());
    assert_names_absent(&report);
}

#[test]
fn guard_counts_are_not_printed_for_a_proof_the_guard_kept() {
    let work = Workspace::new();
    work.record("clean", "echo compiled");
    let into = work.base.join("payload");
    let out = work.pack(&into, &["--min-seconds", "0"]);
    let report = text(&out);
    assert!(out.status.success(), "{report}");
    assert!(report.contains("packed 1 proofs"), "{report}");
    assert_eq!(guard_line(&report), None, "{report}");
}

#[test]
fn a_text_refusal_prints_no_path_counts() {
    let work = Workspace::new();
    let token = "verysecret_token_value_987654";
    let out = work
        .stoop()
        .env("MY_TEST_SECRET_TOKEN", token)
        .args(["run", "--key", "leak", "--", "sh", "-c", "echo hi"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    let file = work.root.join(".stoop/proofs/leak.json");
    let mut stored = read_proof_file(&file);
    stored["proofs"][0]["argv"] = serde_json::json!(["deploy", token]);
    write_proof_file(&file, &stored);
    let digest = proof_digest(&stored["proofs"][0]);
    let into = work.base.join("text");
    let out = work
        .stoop()
        .env("MY_TEST_SECRET_TOKEN", token)
        .args(["store", "pack", "--store", ".stoop", "--into"])
        .arg(&into)
        .args(["--key", "leak", "--proof", &digest])
        .output()
        .unwrap();
    let report = text(&out);
    assert!(out.status.success(), "{report}");
    assert!(report.contains("(0 path, 1 text)"), "{report}");
    assert_eq!(guard_line(&report), None, "{report}");
}

//! Capture and restore through the real recorder.
#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

mod common;
mod support;

use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);
struct Workspace(PathBuf);
impl Workspace {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "stoop-restore-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        Self(root)
    }
    fn invoke(&self, verb: &str, opts: &[&str], script: &str, env: &[(&str, &str)]) -> Output {
        let mut command = support::stoop();
        command
            .current_dir(&self.0)
            .args([verb, "--key", "capture"])
            .args(opts)
            .args(["--", "sh", "-c", script])
            .env_remove("STOOP_RESTORE")
            .env_remove("STOOP_OUTPUTS_STORE")
            .env_remove("STOOP_STORE")
            .env_remove("STOOP_FULL")
            .env_remove("STOOP_OFF")
            .env("STOOP_LEARN_VOLATILE", "0");
        for (name, value) in env {
            command.env(name, value);
        }
        command.output().unwrap()
    }
    fn run(&self, opts: &[&str], script: &str) -> Output {
        self.invoke("run", opts, script, &[])
    }
    fn proof(&self) -> Value {
        let bytes = fs::read(self.0.join(".stoop/proofs/capture.json")).unwrap();
        serde_json::from_slice::<Value>(&bytes).unwrap()["proofs"][0].clone()
    }
    fn manifest(&self, proof: &Value) -> Value {
        let hash = proof["restore"]["manifest"]
            .as_str()
            .unwrap()
            .strip_prefix("m-")
            .unwrap();
        let bytes = fs::read(
            self.0
                .join(".stoop/outputs/v1/manifests")
                .join(&hash[..2])
                .join(format!("{}.json", &hash[2..])),
        )
        .unwrap();
        assert_eq!(blake3::hash(&bytes).to_hex().as_str(), hash);
        serde_json::from_slice(&bytes).unwrap()
    }
}
impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}
fn passed(output: &Output) {
    assert!(output.status.success(), "{}", stderr(output));
}
fn refusal(work: &Workspace, script: &str, expected: &str) {
    let output = work.run(&["--restore", "out"], script);
    passed(&output);
    assert!(
        stderr(&output).contains(&format!("not restorable: {expected}")),
        "{}",
        stderr(&output)
    );
    assert!(stderr(&output).contains("recorded"), "{}", stderr(&output));
    assert!(work.proof().get("restore").is_none());
}

#[test]
fn records_manifest_and_bytes_without_changing_skip() {
    let work = Workspace::new();
    let script =
        "mkdir -p out/s; printf hi > out/a; printf x > out/s/b; chmod +x out/s/b; ln -s a out/l";
    let output = work.run(&["--restore", "out"], script);
    passed(&output);
    assert!(
        stderr(&output).contains("stored 5 outputs (3 bytes)"),
        "{}",
        stderr(&output)
    );
    let proof = work.proof();
    let manifest = work.manifest(&proof);
    assert_eq!(manifest["format"], "stoop.outputs/1");
    assert_eq!(manifest["key"], "capture");
    assert!(proof["unplannable"]
        .as_array()
        .unwrap()
        .iter()
        .any(|reason| {
            reason == "its outputs are restored on a skip, which a planned job skip cannot do"
        }));
    assert!(manifest["core"].as_str().unwrap().starts_with("p-"));
    let entries = manifest["roots"][0]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 5);
    let outputs = proof["outputs"].as_array().unwrap();
    for entry in entries {
        let path = entry["path"].as_str().unwrap();
        let id = entry["id"].as_str().unwrap();
        assert!(
            outputs
                .iter()
                .any(|output| output["path"] == path && output["id"] == id),
            "missing {path}={id}: {outputs:?}"
        );
        if let Some(hash) = id.strip_prefix("f:").or_else(|| id.strip_prefix("x:")) {
            let object = work
                .0
                .join(".stoop/outputs/v1/objects")
                .join(&hash[..2])
                .join(&hash[2..]);
            assert_eq!(
                fs::read(object).unwrap(),
                fs::read(work.0.join(path)).unwrap()
            );
        }
    }
    let without = work.run(&[], script);
    let with = work.run(&["--restore", "out"], script);
    passed(&without);
    passed(&with);
    assert!(
        stderr(&without).contains("stoop: skip capture:"),
        "{}",
        stderr(&without)
    );
    assert!(
        stderr(&with).contains("stoop: skip capture:"),
        "{}",
        stderr(&with)
    );
    let decision = |output: &Output| {
        let text = stderr(output);
        let line = text
            .lines()
            .find(|line| line.starts_with("stoop: skip capture:"))
            .unwrap();
        assert!(line.ends_with("ms)"), "{line}");
        line.split_once(" since ").unwrap().0.to_owned()
    };
    assert_eq!(decision(&without), decision(&with));
    assert_eq!(without.stdout, with.stdout);
}

#[test]
fn mutant_dropping_absence_check_refuses_existing_root_and_records_proof() {
    let work = Workspace::new();
    fs::create_dir(work.0.join("out")).unwrap();
    refusal(&work, "printf hi > out/a", "out existed before the run");
}

#[test]
fn uncreated_output_and_symlink_ancestor_are_refused() {
    let work = Workspace::new();
    refusal(&work, ":", "the run did not create out");
    let work = Workspace::new();
    symlink("missing", work.0.join("alias")).unwrap();
    let result = work.run(&["--restore", "alias/out"], "touch ran");
    assert_eq!(result.status.code(), Some(2), "{}", stderr(&result));
    assert!(
        stderr(&result).contains("--restore alias/out: alias is a link"),
        "{}",
        stderr(&result)
    );
    assert!(!work.0.join("ran").exists());
    symlink("missing", work.0.join("out")).unwrap();
    let result = work.run(&["--restore", "out"], "touch ran");
    assert_eq!(result.status.code(), Some(2), "{}", stderr(&result));
    assert!(
        stderr(&result).contains("--restore out: out is a link"),
        "{}",
        stderr(&result)
    );
    assert!(!work.0.join("ran").exists());
}

#[test]
fn mutant_accepting_dangling_explicit_store_runs_command() {
    let work = Workspace::new();
    symlink("missing", work.0.join("alias")).unwrap();
    for option in ["--store", "--outputs-store"] {
        let output = work.run(&[option, "alias/cache", "--restore", "out"], "touch ran");
        assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
        assert!(
            stderr(&output).contains("cannot resolve the store path"),
            "{}",
            stderr(&output)
        );
        assert!(!work.0.join("ran").exists());
    }
}

#[test]
fn mutant_skipping_store_route_recheck_writes_inside_output() {
    let work = Workspace::new();
    fs::create_dir(work.0.join("safe")).unwrap();
    symlink("safe", work.0.join("alias")).unwrap();
    let output = work.run(
        &["--restore", "out", "--outputs-store", "alias/cache"],
        "mkdir out; rm alias; ln -s out alias; printf x > out/a",
    );
    passed(&output);
    assert!(
        stderr(&output).contains("not restorable: out contains the stoop store"),
        "{}",
        stderr(&output)
    );
    assert!(!work.0.join("out/cache").exists());
    assert!(work.proof().get("restore").is_none());
}

#[test]
fn mutant_recomputing_proof_store_identity_uses_new_alias_target() {
    let work = Workspace::new();
    fs::create_dir(work.0.join("safe")).unwrap();
    fs::create_dir(work.0.join("other")).unwrap();
    symlink("safe", work.0.join("alias")).unwrap();
    let output = work.run(
        &[
            "--store",
            "alias",
            "--outputs-store",
            "cache",
            "--restore",
            "out",
        ],
        "mkdir out; printf x > out/a; rm alias; ln -s other alias",
    );
    passed(&output);
    assert!(
        stderr(&output).contains("stored 2 outputs"),
        "{}",
        stderr(&output)
    );
    assert!(work.0.join("safe/proofs/capture.json").exists());
    assert!(!work.0.join("other/proofs/capture.json").exists());
    assert_eq!(
        fs::read(work.0.join("cache/v1/owner")).unwrap(),
        fs::canonicalize(work.0.join("safe"))
            .unwrap()
            .as_os_str()
            .as_encoded_bytes()
    );
}

#[test]
fn mutant_accepting_symlink_as_declared_root_is_refused() {
    let work = Workspace::new();
    refusal(&work, "ln -s out out", "out is a symbolic link");
}

#[test]
fn mutant_reusing_group_writable_store_object_is_refused() {
    let work = Workspace::new();
    let script = "mkdir out; printf bytes > out/a";
    passed(&work.run(&["--restore", "out"], script));
    let hash = blake3::hash(b"bytes").to_hex().to_string();
    let object = work
        .0
        .join(".stoop/outputs/v1/objects")
        .join(&hash[..2])
        .join(&hash[2..]);
    fs::set_permissions(&object, fs::Permissions::from_mode(0o666)).unwrap();
    fs::remove_dir_all(work.0.join("out")).unwrap();
    let output = work.run(&["--restore", "out"], script);
    passed(&output);
    assert!(
        stderr(&output).contains("writable by other users"),
        "{}",
        stderr(&output)
    );
    assert!(work.proof().get("restore").is_none());
}

#[test]
fn mutant_echoing_invalid_restore_environment_leaks_its_value() {
    use std::os::unix::ffi::OsStringExt;
    let work = Workspace::new();
    let secret = std::ffi::OsString::from_vec(b"private-value-\xff".to_vec());
    let output = support::stoop()
        .current_dir(&work.0)
        .args(["run", "--", "sh", "-c", "touch ran"])
        .env("STOOP_RESTORE", secret)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("STOOP_RESTORE is not valid UTF-8"));
    assert!(!stderr(&output).contains("private-value"));
    assert!(!work.0.join("ran").exists());
}

#[test]
fn mutant_unescaped_output_path_injects_diagnostic_line() {
    let work = Workspace::new();
    let name = "out\n::error::injected";
    let script = format!("mkdir '{name}'; ln -s /etc '{name}/link'");
    let output = work.run(&["--restore", name], &script);
    passed(&output);
    let message = stderr(&output);
    assert!(message.contains("not restorable:"), "{message}");
    assert!(!message.contains("\n::error::injected"), "{message}");
    assert!(
        message.contains("out\\u{a}%3A%3Aerror%3A%3Ainjected/link"),
        "{message}"
    );
}

#[test]
fn mutant_unreadable_outputs_reported_as_changed() {
    for script in [
        "mkdir out; printf x > out/a; chmod 000 out/a",
        "mkdir -p out/a; chmod 000 out/a",
    ] {
        let work = Workspace::new();
        refusal(
            &work,
            script,
            "out/a could not be read: Permission denied (os error 13)",
        );
    }
}

#[test]
fn mutant_following_links_fifo_and_external_link_are_refused() {
    let work = Workspace::new();
    refusal(
        &work,
        "mkdir out; mkfifo out/pipe",
        "out/pipe is a special file",
    );
    let work = Workspace::new();
    refusal(
        &work,
        "mkdir out; ln -s /etc out/escape",
        "out/escape is a link that leaves out",
    );
}

#[test]
fn mutant_dropping_reserved_name_check_refuses_nested_git() {
    let work = Workspace::new();
    refusal(
        &work,
        "mkdir -p out/vendor/.git; printf x > out/vendor/.git/config",
        "out/vendor/.git is a reserved name",
    );
    let work = Workspace::new();
    refusal(
        &work,
        "mkdir -p out/vendor/.STOOP; printf x > out/vendor/.STOOP/config",
        "out/vendor/.STOOP is a reserved name",
    );
}

#[test]
fn linked_implicit_store_and_writable_store_are_refused() {
    let work = Workspace::new();
    let external = Workspace::new();
    symlink(&external.0, work.0.join(".stoop")).unwrap();
    let output = work.run(&["--restore", "out"], "mkdir out");
    passed(&output);
    assert!(
        stderr(&output).contains("is reached through a link inside the repository"),
        "{}",
        stderr(&output)
    );
    let work = Workspace::new();
    let store = work.0.join(".stoop/outputs");
    fs::create_dir_all(&store).unwrap();
    fs::set_permissions(&store, fs::Permissions::from_mode(0o770)).unwrap();
    let output = work.run(&["--restore", "out"], "mkdir out");
    passed(&output);
    assert!(
        stderr(&output).contains("is writable by other users"),
        "{}",
        stderr(&output)
    );
    assert!(work.proof().get("restore").is_none());
}

#[test]
fn mismatched_owner_and_unwritable_store_still_record_proofs() {
    let shared = Workspace::new();
    let first = Workspace::new();
    let second = Workspace::new();
    let output_store = shared.0.join("outputs");
    let location = output_store.to_str().unwrap();
    let recorded = first.run(
        &["--restore", "out", "--outputs-store", location],
        "mkdir out",
    );
    passed(&recorded);
    assert!(
        stderr(&recorded).contains("stored 1 outputs"),
        "{}",
        stderr(&recorded)
    );
    let refused = second.run(
        &["--restore", "out", "--outputs-store", location],
        "mkdir out",
    );
    passed(&refused);
    assert!(
        stderr(&refused)
            .contains("not restorable: the outputs store belongs to another proof store"),
        "{}",
        stderr(&refused)
    );
    assert!(second.proof().get("restore").is_none());

    let blocked = Workspace::new();
    let file = blocked.0.join("not-a-directory");
    fs::write(&file, "x").unwrap();
    let nested = file.join("outputs");
    let refused = blocked.run(
        &[
            "--restore",
            "out",
            "--outputs-store",
            nested.to_str().unwrap(),
        ],
        "mkdir out",
    );
    passed(&refused);
    assert!(
        stderr(&refused).contains("not restorable: could not write the outputs store:"),
        "{}",
        stderr(&refused)
    );
    assert!(blocked.proof().get("restore").is_none());
}

#[test]
fn changed_unit_hooks_do_not_capture_outputs() {
    let work = Workspace::new();
    let mut command = support::stoop();
    let output = command
        .current_dir(&work.0)
        .args([
            "run",
            "--key",
            "capture",
            "--restore",
            "out",
            "--",
            "sh",
            "-c",
            "mkdir out; printf hi > out/a",
            "sh",
            "{changed:*.t}",
        ])
        .env_remove("STOOP_RESTORE")
        .env_remove("STOOP_OUTPUTS_STORE")
        .env_remove("STOOP_STORE")
        .env_remove("STOOP_FULL")
        .env_remove("STOOP_OFF")
        .env("STOOP_LEARN_VOLATILE", "0")
        .output()
        .unwrap();
    passed(&output);
    let message = stderr(&output);
    assert!(
        message.contains("not restorable: changed-unit hooks cannot restore outputs yet"),
        "{message}"
    );
    let key = message
        .lines()
        .find_map(|line| {
            line.strip_prefix("stoop: recorded ")
                .and_then(|line| line.split_once(" inputs for "))
                .map(|(_, key)| key)
        })
        .unwrap_or_else(|| panic!("no hook proof was recorded: {message}"));
    assert!(key.starts_with("hook-capture-"), "{key}");
    let proof_path = work.0.join(".stoop/proofs").join(format!("{key}.json"));
    let proof = serde_json::from_slice::<Value>(&fs::read(proof_path).unwrap()).unwrap();
    assert!(proof["proofs"][0].get("restore").is_none());
}

#[test]
fn roots_from_flags_and_environment_are_normalized_and_combined() {
    let work = Workspace::new();
    let store = work.0.join("captured");
    let mut command = support::stoop();
    let output = command
        .current_dir(&work.0)
        .args([
            "run",
            "--key",
            "capture",
            "--restore",
            "./z/",
            "--restore",
            "a/../z",
            "--",
            "sh",
            "-c",
            "mkdir -p z; printf b > b",
        ])
        .env("STOOP_RESTORE", "b\nz\n")
        .env("STOOP_OUTPUTS_STORE", &store)
        .env_remove("STOOP_STORE")
        .env_remove("STOOP_FULL")
        .env_remove("STOOP_OFF")
        .env("STOOP_LEARN_VOLATILE", "0")
        .output()
        .unwrap();
    passed(&output);
    let proof = work.proof();
    assert_eq!(proof["restore"]["roots"], serde_json::json!(["b", "z"]));
    let hash = proof["restore"]["manifest"]
        .as_str()
        .unwrap()
        .strip_prefix("m-")
        .unwrap();
    assert!(store
        .join("v1/manifests")
        .join(&hash[..2])
        .join(format!("{}.json", &hash[2..]))
        .is_file());
}

#[test]
fn ignored_outputs_are_captured_without_becoming_proof_outputs() {
    let work = Workspace::new();
    fs::write(work.0.join(".stoopignore"), "out\n").unwrap();
    let output = work.run(&["--restore", "out"], "mkdir out; printf ignored > out/a");
    passed(&output);
    let proof = work.proof();
    assert!(!proof["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["path"] == "out/a"));
    let manifest = work.manifest(&proof);
    assert!(manifest["roots"][0]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["path"] == "out/a"));
}

#[test]
fn mcp_run_drops_restore_environment_before_executing() {
    let work = Workspace::new();
    let mut server = common::Mcp::spawn_env(
        &["--allow-run"],
        &work.0,
        &[
            ("STOOP_RESTORE", "forbidden"),
            ("STOOP_OUTPUTS_STORE", "forbidden-store"),
        ],
    );
    let result = server.call(
        json!(1),
        "tools/call",
        common::modern(common::tool_call(
            "run",
            json!({"argv": ["sh", "-c", "test -z \"${STOOP_RESTORE+x}\" && test -z \"${STOOP_OUTPUTS_STORE+x}\""]}),
        )),
    );
    assert_eq!(
        common::result(&result)["structuredContent"]["exit_code"],
        0,
        "{result}"
    );
    assert!(!work.0.join("forbidden-store").exists());
    server.finish();
}

#[test]
fn outside_and_reserved_declarations_fail_before_the_command() {
    let work = Workspace::new();
    for (path, reason) in [
        ("../x", "is outside the repository"),
        (".", "is the repository root"),
        (".git/config", "is inside .git"),
        (".stoop/outputs", "is inside the stoop store"),
        (".stoopignore", "is .stoopignore or .stoop.toml"),
    ] {
        let output = work.run(&["--restore", path], "touch ran");
        assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
        assert!(stderr(&output).contains(reason), "{}", stderr(&output));
        assert!(!work.0.join("ran").exists());
    }
    let output = work.run(&["--restore", "out", "--restore", "out/a"], "touch ran");
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("overlaps out"));
    let output = work.run(
        &["--restore", "a", "--restore", "a-foo", "--restore", "a/b"],
        "touch ran",
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("--restore a/b: overlaps a"),
        "{}",
        stderr(&output)
    );
    assert!(!work.0.join("ran").exists());
}

#[test]
fn oversized_and_overdeep_roots_are_usage_errors_before_launch() {
    let work = Workspace::new();
    for (path, reason) in [
        ("x".repeat(4097), "exceeds 4096 UTF-8 bytes"),
        (vec!["x"; 256].join("/"), "exceeds 255 path components"),
    ] {
        let output = work.run(&["--restore", &path], "touch ran");
        assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
        assert!(stderr(&output).contains(reason), "{}", stderr(&output));
        assert!(!work.0.join("ran").exists());
    }
}

#[test]
fn mutant_dropping_reverse_store_check_refuses_both_store_directions() {
    let work = Workspace::new();
    for option in ["--store", "--outputs-store"] {
        let output = work.run(&[option, "out/cache", "--restore", "out"], "touch ran");
        assert_eq!(output.status.code(), Some(2));
        assert!(
            stderr(&output).contains("contains the stoop store"),
            "{}",
            stderr(&output)
        );
        assert!(!work.0.join("ran").exists());
        let output = work.run(
            &[option, "out/cache", "--restore", "out/cache/item"],
            "touch ran",
        );
        assert_eq!(output.status.code(), Some(2));
        assert!(
            stderr(&output).contains("is inside the stoop store"),
            "{}",
            stderr(&output)
        );
        assert!(!work.0.join("ran").exists());
    }
}
#[test]
fn oversized_ignored_file_is_refused_without_reading_its_contents() {
    let work = Workspace::new();
    fs::write(work.0.join(".stoopignore"), "out\n").unwrap();
    refusal(
        &work,
        "mkdir out; truncate -s 4294967297 out/large",
        "outputs exceed 4294967296 bytes",
    );
}

#[test]
fn recorder_refuses_invalid_utf8_before_capture() {
    let work = Workspace::new();
    let output = work.run(
        &["--restore", "out"],
        "mkdir out; touch \"out/$(printf '\\377')\"",
    );
    passed(&output);
    assert!(
        stderr(&output)
            .contains("not recorded: it used a path in the repository that is not valid UTF-8"),
        "{}",
        stderr(&output)
    );
    assert!(!work.0.join(".stoop/proofs/capture.json").exists());
}

#[test]
fn mutant_recomputing_default_store_after_launch_follows_retargeted_alias() {
    let work = Workspace::new();
    let outside = Workspace::new();
    let original = outside.0.join("original");
    let replacement = outside.0.join("replacement");
    let alias = outside.0.join("store-link");
    fs::create_dir(&original).unwrap();
    fs::create_dir(&replacement).unwrap();
    symlink(&original, &alias).unwrap();
    let output = support::stoop()
        .current_dir(&work.0)
        .args(["run", "--key", "capture", "--restore", "out", "--store"])
        .arg(&alias)
        .args([
            "--",
            "sh",
            "-c",
            "mkdir out; printf hi > out/a; rm \"$1\"; ln -s \"$2\" \"$1\"",
            "stoop-test",
        ])
        .arg(&alias)
        .arg(&replacement)
        .env_remove("STOOP_RESTORE")
        .env_remove("STOOP_OUTPUTS_STORE")
        .env_remove("STOOP_STORE")
        .env_remove("STOOP_FULL")
        .env_remove("STOOP_OFF")
        .env("STOOP_LEARN_VOLATILE", "0")
        .output()
        .unwrap();
    passed(&output);
    assert!(
        stderr(&output).contains("stored 2 outputs (2 bytes)"),
        "{}",
        stderr(&output)
    );
    let proof: Value =
        serde_json::from_slice(&fs::read(original.join("proofs/capture.json")).unwrap()).unwrap();
    assert!(proof["proofs"][0]["restore"].is_object());
    assert!(original.join("outputs/v1/manifests").is_dir());
    assert!(!replacement.join("outputs").exists());
}

const RESTORE_SCRIPT: &str = "mkdir -p counter; if test -e counter/runs; then printf x >> counter/runs; exit 0; fi; printf x > counter/runs; mkdir -p out/s; printf hi > out/a; printf x > out/s/b; chmod +x out/s/b; ln -s a out/l";
const TWO_ROOTS_SCRIPT: &str = "mkdir -p counter; if test -e counter/runs; then printf x >> counter/runs; exit 0; fi; printf x > counter/runs; mkdir a b; printf aa > a/file; printf bb > b/file";

fn restore_fixture(script: &str, roots: &[&str]) -> Workspace {
    let work = Workspace::new();
    fs::write(work.0.join(".stoopignore"), "counter\n").unwrap();
    let mut flags = Vec::new();
    for root in roots {
        flags.extend(["--restore", *root]);
    }
    let output = work.run(&flags, script);
    passed(&output);
    assert!(stderr(&output).contains("stored "), "{}", stderr(&output));
    assert_eq!(fs::read(work.0.join("counter/runs")).unwrap(), b"x");
    work
}

fn object_path(work: &Workspace, bytes: &[u8]) -> PathBuf {
    let hash = blake3::hash(bytes).to_hex().to_string();
    work.0
        .join(".stoop/outputs/v1/objects")
        .join(&hash[..2])
        .join(&hash[2..])
}

fn expect_run(work: &Workspace, opts: &[&str], script: &str, reason: &str) {
    let result = work.run(opts, script);
    passed(&result);
    assert!(
        stderr(&result).contains("stoop: run capture"),
        "{}",
        stderr(&result)
    );
    assert!(stderr(&result).contains(reason), "{}", stderr(&result));
    assert_eq!(fs::read(work.0.join("counter/runs")).unwrap(), b"xx");
}

fn rewrite_manifest_path(work: &Workspace, bad: &str) {
    let proof_path = work.0.join(".stoop/proofs/capture.json");
    let mut proofs: Value = serde_json::from_slice(&fs::read(&proof_path).unwrap()).unwrap();
    let mut manifest = work.manifest(&proofs["proofs"][0]);
    manifest["roots"][0]["entries"][1]["path"] = bad.into();
    let bytes = serde_json::to_vec(&manifest).unwrap();
    let hash = blake3::hash(&bytes).to_hex().to_string();
    let shard = work.0.join(".stoop/outputs/v1/manifests").join(&hash[..2]);
    fs::create_dir_all(&shard).unwrap();
    fs::set_permissions(&shard, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(shard.join(format!("{}.json", &hash[2..])), bytes).unwrap();
    proofs["proofs"][0]["restore"]["manifest"] = format!("m-{hash}").into();
    fs::write(proof_path, serde_json::to_vec(&proofs).unwrap()).unwrap();
}

#[test]
fn restores_a_fresh_checkout_and_skips_in_place() {
    let work = restore_fixture(RESTORE_SCRIPT, &["out"]);
    let in_place = work.run(&["--restore", "out"], RESTORE_SCRIPT);
    passed(&in_place);
    assert!(
        stderr(&in_place).contains("stoop: skip capture"),
        "{}",
        stderr(&in_place)
    );
    assert!(
        !stderr(&in_place).contains("; restored"),
        "{}",
        stderr(&in_place)
    );
    fs::remove_dir_all(work.0.join("out")).unwrap();
    let restored = work.run(&["--restore", "out"], RESTORE_SCRIPT);
    passed(&restored);
    assert!(
        stderr(&restored).contains("; restored 5 outputs (3 bytes)"),
        "{}",
        stderr(&restored)
    );
    assert_eq!(fs::read(work.0.join("out/a")).unwrap(), b"hi");
    assert_eq!(fs::read(work.0.join("out/s/b")).unwrap(), b"x");
    assert_ne!(
        fs::metadata(work.0.join("out/s/b"))
            .unwrap()
            .permissions()
            .mode()
            & 0o111,
        0
    );
    assert_eq!(
        fs::read_link(work.0.join("out/l")).unwrap(),
        PathBuf::from("a")
    );
    assert_eq!(fs::read(work.0.join("counter/runs")).unwrap(), b"x");
}

#[test]
fn explain_plans_a_restore_without_writing() {
    let work = restore_fixture(RESTORE_SCRIPT, &["out"]);
    fs::remove_dir_all(work.0.join("out")).unwrap();
    let explained = work.invoke("explain", &["--restore", "out"], RESTORE_SCRIPT, &[]);
    passed(&explained);
    assert!(
        stderr(&explained).contains("restorable: out (5 outputs)"),
        "{}",
        stderr(&explained)
    );
    assert!(
        stderr(&explained).contains("would restore 5 outputs (3 bytes)"),
        "{}",
        stderr(&explained)
    );
    assert!(!work.0.join("out").exists());
    assert_eq!(fs::read(work.0.join("counter/runs")).unwrap(), b"x");
}

#[test]
fn no_record_can_restore_and_changed_roots_cannot() {
    let work = restore_fixture(RESTORE_SCRIPT, &["out"]);
    fs::remove_dir_all(work.0.join("out")).unwrap();
    let result = work.run(&["--no-record", "--restore", "out"], RESTORE_SCRIPT);
    passed(&result);
    assert!(
        stderr(&result).contains("restored 5 outputs"),
        "{}",
        stderr(&result)
    );
    fs::remove_dir_all(work.0.join("out")).unwrap();
    let explained = work.invoke("explain", &["--restore", "other"], RESTORE_SCRIPT, &[]);
    assert_eq!(explained.status.code(), Some(1), "{}", stderr(&explained));
    assert!(
        stderr(&explained).contains("roots: the proof restores out; this run declares other"),
        "{}",
        stderr(&explained)
    );
    expect_run(&work, &["--restore", "other"], RESTORE_SCRIPT, "output out");
    assert!(!work.0.join("out").exists());
    assert!(!work.0.join("other").exists());
}

#[test]
fn mutant_accepting_missing_output_entry_skips() {
    let work = restore_fixture(RESTORE_SCRIPT, &["out"]);
    fs::remove_file(work.0.join("out/a")).unwrap();
    expect_run(
        &work,
        &["--restore", "out"],
        RESTORE_SCRIPT,
        "out/a missing",
    );
    assert!(!work.0.join("out/a").exists());
    assert_eq!(fs::read(work.0.join("out/s/b")).unwrap(), b"x");
}

#[test]
fn mutant_accepting_extra_output_entry_skips() {
    let work = restore_fixture(RESTORE_SCRIPT, &["out"]);
    fs::write(work.0.join("out/extra"), b"extra").unwrap();
    expect_run(
        &work,
        &["--restore", "out"],
        RESTORE_SCRIPT,
        "out/extra appeared",
    );
    assert_eq!(fs::read(work.0.join("out/extra")).unwrap(), b"extra");
}

#[test]
fn mutant_accepting_mixed_roots_skips() {
    let work = restore_fixture(TWO_ROOTS_SCRIPT, &["a", "b"]);
    fs::remove_dir_all(work.0.join("b")).unwrap();
    expect_run(
        &work,
        &["--restore", "a", "--restore", "b"],
        TWO_ROOTS_SCRIPT,
        "outputs are partly in place",
    );
    assert_eq!(fs::read(work.0.join("a/file")).unwrap(), b"aa");
    assert!(!work.0.join("b").exists());
}

#[test]
fn missing_blob_runs_without_restoring() {
    let work = restore_fixture(RESTORE_SCRIPT, &["out"]);
    fs::remove_dir_all(work.0.join("out")).unwrap();
    fs::remove_file(object_path(&work, b"hi")).unwrap();
    expect_run(
        &work,
        &["--restore", "out"],
        RESTORE_SCRIPT,
        "missing from the outputs store",
    );
    assert!(!work.0.join("out").exists());
}

#[test]
fn mutant_skipping_blob_hash_check_restores_corruption() {
    let work = restore_fixture(RESTORE_SCRIPT, &["out"]);
    fs::remove_dir_all(work.0.join("out")).unwrap();
    fs::write(object_path(&work, b"hi"), b"ho").unwrap();
    expect_run(
        &work,
        &["--restore", "out"],
        RESTORE_SCRIPT,
        "does not match its hash",
    );
    assert!(!work.0.join("out").exists());
}

#[test]
fn mutant_accepting_traversal_in_manifest_runs_instead() {
    let work = restore_fixture(RESTORE_SCRIPT, &["out"]);
    fs::remove_dir_all(work.0.join("out")).unwrap();
    rewrite_manifest_path(&work, "../escape");
    expect_run(&work, &["--restore", "out"], RESTORE_SCRIPT, "manifest");
    assert!(!work.0.join("out").exists());
    assert!(!work.0.join("escape").exists());
}

#[test]
fn mutant_accepting_reserved_component_in_manifest_runs_instead() {
    let work = restore_fixture(RESTORE_SCRIPT, &["out"]);
    fs::remove_dir_all(work.0.join("out")).unwrap();
    rewrite_manifest_path(&work, "out/.GiT/config");
    expect_run(&work, &["--restore", "out"], RESTORE_SCRIPT, "manifest");
    assert!(!work.0.join("out").exists());
}

#[test]
fn blob_symlink_is_never_followed() {
    let work = restore_fixture(RESTORE_SCRIPT, &["out"]);
    fs::remove_dir_all(work.0.join("out")).unwrap();
    let object = object_path(&work, b"hi");
    fs::remove_file(&object).unwrap();
    symlink("/etc/passwd", object).unwrap();
    expect_run(
        &work,
        &["--restore", "out"],
        RESTORE_SCRIPT,
        "cannot restore",
    );
    assert!(!work.0.join("out").exists());
}

#[test]
fn mutant_following_output_root_link_skips() {
    let work = restore_fixture(RESTORE_SCRIPT, &["out"]);
    let outside = Workspace::new();
    fs::rename(work.0.join("out"), outside.0.join("tree")).unwrap();
    symlink(outside.0.join("tree"), work.0.join("out")).unwrap();
    expect_run(
        &work,
        &["--restore", "out"],
        RESTORE_SCRIPT,
        "output out differs",
    );
    assert_eq!(fs::read(outside.0.join("tree/a")).unwrap(), b"hi");
    assert!(fs::symlink_metadata(work.0.join("out"))
        .unwrap()
        .file_type()
        .is_symlink());
}

#[test]
fn missing_second_blob_leaves_both_roots_absent() {
    let work = restore_fixture(TWO_ROOTS_SCRIPT, &["a", "b"]);
    fs::remove_dir_all(work.0.join("a")).unwrap();
    fs::remove_dir_all(work.0.join("b")).unwrap();
    fs::remove_file(object_path(&work, b"bb")).unwrap();
    expect_run(
        &work,
        &["--restore", "a", "--restore", "b"],
        TWO_ROOTS_SCRIPT,
        "missing from the outputs store",
    );
    assert!(!work.0.join("a").exists());
    assert!(!work.0.join("b").exists());
}

#[test]
fn full_and_off_never_restore() {
    for flag in ["STOOP_FULL", "STOOP_OFF"] {
        let work = restore_fixture(RESTORE_SCRIPT, &["out"]);
        fs::remove_dir_all(work.0.join("out")).unwrap();
        let result = work.invoke("run", &["--restore", "out"], RESTORE_SCRIPT, &[(flag, "1")]);
        passed(&result);
        assert!(
            !stderr(&result).contains("; restored"),
            "{}",
            stderr(&result)
        );
        assert!(!work.0.join("out").exists());
        assert_eq!(fs::read(work.0.join("counter/runs")).unwrap(), b"xx");
    }
}

#[test]
fn mutant_skipping_core_check_accepts_forged_proof() {
    let work = restore_fixture(RESTORE_SCRIPT, &["out"]);
    fs::remove_dir_all(work.0.join("out")).unwrap();
    let proof_path = work.0.join(".stoop/proofs/capture.json");
    let mut proofs: Value = serde_json::from_slice(&fs::read(&proof_path).unwrap()).unwrap();
    proofs["proofs"][0]["unplannable"]
        .as_array_mut()
        .unwrap()
        .push("forged".into());
    fs::write(proof_path, serde_json::to_vec(&proofs).unwrap()).unwrap();
    expect_run(
        &work,
        &["--restore", "out"],
        RESTORE_SCRIPT,
        "belongs to another proof",
    );
    assert!(!work.0.join("out").exists());
}

#[test]
fn ignored_entries_under_a_declared_root_are_compared() {
    let work = Workspace::new();
    fs::write(work.0.join(".stoopignore"), "counter\nout\n").unwrap();
    let recorded = work.run(&["--restore", "out"], RESTORE_SCRIPT);
    passed(&recorded);
    assert!(
        stderr(&recorded).contains("stored 5 outputs"),
        "{}",
        stderr(&recorded)
    );
    fs::write(work.0.join("out/a"), b"changed").unwrap();
    expect_run(
        &work,
        &["--restore", "out"],
        RESTORE_SCRIPT,
        "out/a changed",
    );
    assert_eq!(fs::read(work.0.join("out/a")).unwrap(), b"changed");
}

#[test]
fn status_fd_reports_restored_counts() {
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    let work = restore_fixture(RESTORE_SCRIPT, &["out"]);
    fs::remove_dir_all(work.0.join("out")).unwrap();
    let status_path = work.0.join("counter/status");
    let status_file = fs::File::create(&status_path).unwrap();
    let source = status_file.as_raw_fd();
    let mut command = support::stoop();
    command
        .current_dir(&work.0)
        .args([
            "run",
            "--key",
            "capture",
            "--restore",
            "out",
            "--status-fd",
            "9",
            "--",
            "sh",
            "-c",
            RESTORE_SCRIPT,
        ])
        .env_remove("STOOP_RESTORE")
        .env_remove("STOOP_OUTPUTS_STORE")
        .env_remove("STOOP_STORE")
        .env_remove("STOOP_FULL")
        .env_remove("STOOP_OFF")
        .env("STOOP_LEARN_VOLATILE", "0");
    // SAFETY: dup2 and fcntl are async-signal-safe and use the inherited descriptor.
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(source, 9) < 0 || libc::fcntl(9, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let result = command.output().unwrap();
    passed(&result);
    let status: Value = serde_json::from_slice(&fs::read(status_path).unwrap()).unwrap();
    assert_eq!(status["decision"], "skipped");
    assert_eq!(status["restored"], json!({"entries": 5, "bytes": 3}));
    assert_eq!(fs::read(work.0.join("counter/runs")).unwrap(), b"x");
}

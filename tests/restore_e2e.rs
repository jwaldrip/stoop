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
const CONTROL_ENV_OPTIONS: &[&str] =
    &["--ignore-env", "STOOP_FULL", "--ignore-env", "STOOP_SHADOW"];

fn test_stoop() -> std::process::Command {
    let mut command = support::stoop();
    command.env_remove("GITHUB_ACTIONS");
    command
}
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
        let mut command = test_stoop();
        command
            .current_dir(&self.0)
            .args([verb, "--key", "capture"])
            .args(CONTROL_ENV_OPTIONS)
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
    assert!(
        stderr(&output).contains("stoop: recorded "),
        "{}",
        stderr(&output)
    );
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
        assert!(line.contains("ms); the recorded run took "), "{line}");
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
    let output = test_stoop()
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
    let mut command = test_stoop();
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
    let mut command = test_stoop();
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
    let expected = if support::observer() == support::Observer::Overlay {
        "not recorded: overlay write path is not valid UTF-8"
    } else {
        "not recorded: it used a path in the repository that is not valid UTF-8"
    };
    assert!(stderr(&output).contains(expected), "{}", stderr(&output));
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
    let output = test_stoop()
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

fn assert_no_staging(work: &Workspace) {
    fn walk(dir: &std::path::Path, found: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with(".stoop-restore-")
            {
                found.push(path.clone());
            }
            if entry.file_type().unwrap().is_dir() {
                walk(&path, found);
            }
        }
    }
    let mut found = Vec::new();
    walk(&work.0, &mut found);
    assert!(found.is_empty(), "staging left behind: {found:?}");
}

fn snapshot(dir: &std::path::Path) -> std::collections::BTreeMap<PathBuf, Option<Vec<u8>>> {
    fn walk(dir: &std::path::Path, out: &mut std::collections::BTreeMap<PathBuf, Option<Vec<u8>>>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                out.insert(path.clone(), None);
                walk(&path, out);
            } else {
                out.insert(path.clone(), Some(fs::read(&path).unwrap()));
            }
        }
    }
    let mut out = std::collections::BTreeMap::new();
    walk(dir, &mut out);
    out
}

fn rewrite_manifest_path(work: &Workspace, bad: &str) {
    let proof_path = work.0.join(".stoop/proofs/capture.json");
    let mut proofs: Value = serde_json::from_slice(&fs::read(&proof_path).unwrap()).unwrap();
    let mut manifest = work.manifest(&proofs["proofs"][0]);
    manifest["roots"][0]["entries"][1]["path"] = bad.into();
    if bad.starts_with("out/.GiT/") {
        let entries = manifest["roots"][0]["entries"].as_array_mut().unwrap();
        entries.push(json!({"path":"out/.GiT","id":"d"}));
        entries.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
        proofs["proofs"][0]["restore"]["entries"] = (entries.len() as u64).into();
    }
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
    let again = work.run(&["--restore", "out"], RESTORE_SCRIPT);
    passed(&again);
    assert!(
        stderr(&again).contains("stoop: skip capture"),
        "{}",
        stderr(&again)
    );
    assert!(!stderr(&again).contains("; restored"), "{}", stderr(&again));
    assert_eq!(fs::read(work.0.join("counter/runs")).unwrap(), b"x");
}

#[test]
fn explain_plans_a_restore_without_writing() {
    let work = restore_fixture(RESTORE_SCRIPT, &["out"]);
    fs::remove_dir_all(work.0.join("out")).unwrap();
    let store_before = snapshot(&work.0.join(".stoop/outputs"));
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
    assert_eq!(snapshot(&work.0.join(".stoop/outputs")), store_before);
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
    assert_eq!(fs::read(work.0.join("counter/runs")).unwrap(), b"x");
    fs::remove_dir_all(work.0.join("out")).unwrap();
    let explained = work.invoke("explain", &["--restore", "other"], RESTORE_SCRIPT, &[]);
    assert_eq!(explained.status.code(), Some(1), "{}", stderr(&explained));
    assert!(
        stderr(&explained).contains("roots: the proof restores out; this run declares other"),
        "{}",
        stderr(&explained)
    );
    expect_run(
        &work,
        &["--restore", "other"],
        RESTORE_SCRIPT,
        "restore roots missing or changed",
    );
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
    assert_no_staging(&work);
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
fn missing_second_blob_is_refused_at_lookup() {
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
fn corrupt_second_blob_rolls_back_the_first_root() {
    let work = restore_fixture(TWO_ROOTS_SCRIPT, &["a", "b"]);
    fs::remove_dir_all(work.0.join("a")).unwrap();
    fs::remove_dir_all(work.0.join("b")).unwrap();
    fs::remove_file(object_path(&work, b"bb")).unwrap();
    fs::write(object_path(&work, b"bb"), b"cc").unwrap();
    expect_run(
        &work,
        &["--restore", "a", "--restore", "b"],
        TWO_ROOTS_SCRIPT,
        "does not match its hash",
    );
    assert!(!work.0.join("a").exists());
    assert!(!work.0.join("b").exists());
    assert_no_staging(&work);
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
    let mut command = test_stoop();
    command
        .current_dir(&work.0)
        .args([
            "run",
            "--key",
            "capture",
            "--ignore-env",
            "STOOP_FULL",
            "--ignore-env",
            "STOOP_SHADOW",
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

fn bounded_run(work: &Workspace, script: &str, environment: &[(&str, &str)]) -> Output {
    bounded_with(work, &["--restore", "out"], script, environment)
}

fn bounded_with(
    work: &Workspace,
    flags: &[&str],
    script: &str,
    environment: &[(&str, &str)],
) -> Output {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    let mut command = test_stoop();
    command
        .current_dir(&work.0)
        .args(["run", "--key", "capture"])
        .args(CONTROL_ENV_OPTIONS)
        .args(flags)
        .args(["--", "sh", "-c", script])
        .env_remove("STOOP_RESTORE")
        .env_remove("STOOP_OUTPUTS_STORE")
        .env_remove("STOOP_STORE")
        .env_remove("STOOP_FULL")
        .env_remove("STOOP_OFF")
        .env("STOOP_LEARN_VOLATILE", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    for (name, value) in environment {
        command.env(name, value);
    }
    let mut child = command.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if Instant::now() >= deadline {
            // SAFETY: this child was placed in its own process group above.
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
            let output = child.wait_with_output().unwrap();
            panic!("stoop did not finish: {}", stderr(&output));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn mutant_holding_the_store_lock_during_a_forced_run_deadlocks() {
    let script = "mkdir -p counter; printf x >> counter/runs; mkdir -p out; printf hi > out/a";
    let work = restore_fixture(script, &["out"]);
    fs::remove_dir_all(work.0.join("out")).unwrap();
    let result = bounded_run(&work, script, &[("STOOP_FULL", "1")]);
    passed(&result);
    assert!(
        stderr(&result).contains("stored 2 outputs"),
        "{}",
        stderr(&result)
    );
    assert_eq!(fs::read(work.0.join("out/a")).unwrap(), b"hi");
    assert_eq!(fs::read(work.0.join("counter/runs")).unwrap(), b"xx");
}

#[test]
fn probe_that_starts_a_restoring_stoop_returns() {
    let work = Workspace::new();
    fs::write(work.0.join(".stoopignore"), "counter\n").unwrap();
    let program = test_stoop();
    let binary = program.get_program().to_str().unwrap();
    // The inner run is forced, so it always captures, and a capture opens the store with an
    // exclusive lock. A probe that ran while this run held its shared lock would block there.
    let probe = "rm -rf inner; STOOP_FULL=1 \"$STOOP_TEST_BIN\" run --key inner --restore inner -- sh -c 'mkdir inner; printf p > inner/a' >/dev/null 2>&1; printf stable";
    let flags = ["--restore", "out", "--probe", probe];
    let environment = [("STOOP_TEST_BIN", binary)];
    let first = bounded_with(&work, &flags, RESTORE_SCRIPT, &environment);
    passed(&first);
    assert!(
        stderr(&first).contains("stored 5 outputs"),
        "{}",
        stderr(&first)
    );
    fs::remove_dir_all(work.0.join("out")).unwrap();
    let second = bounded_with(&work, &flags, RESTORE_SCRIPT, &environment);
    passed(&second);
    assert!(
        stderr(&second).contains("restored 5 outputs"),
        "{}",
        stderr(&second)
    );
    assert_eq!(fs::read(work.0.join("counter/runs")).unwrap(), b"x");
    let inner: Value =
        serde_json::from_slice(&fs::read(work.0.join(".stoop/proofs/inner.json")).unwrap())
            .unwrap();
    assert!(inner["proofs"][0]["restore"].is_object(), "{inner}");
    fs::remove_dir_all(work.0.join("out")).unwrap();
    let forced = bounded_with(
        &work,
        &flags,
        RESTORE_SCRIPT,
        &[("STOOP_TEST_BIN", binary), ("STOOP_FULL", "1")],
    );
    passed(&forced);
    assert!(
        !stderr(&forced).contains("stoop: skip"),
        "{}",
        stderr(&forced)
    );
    assert_eq!(fs::read(work.0.join("counter/runs")).unwrap(), b"xx");
}

#[test]
fn forced_restore_with_unreadable_store_runs_without_a_match() {
    let script = "mkdir -p counter; if test -e counter/fail; then printf x >> counter/runs; exit 17; fi; printf x > counter/runs; mkdir out; printf value > out/a";
    for switch in ["STOOP_FULL", "STOOP_SHADOW"] {
        let work = restore_fixture(script, &["out"]);
        let proof_path = work.0.join(".stoop/proofs/capture.json");
        let proof_before = fs::read(&proof_path).unwrap();
        fs::write(work.0.join("counter/fail"), b"fail").unwrap();
        let lock = work.0.join(".stoop/outputs/v1/lock");
        fs::remove_file(&lock).unwrap();
        symlink("unreadable-target", &lock).unwrap();
        let result = bounded_run(&work, script, &[(switch, "1")]);
        let err = stderr(&result);
        assert_eq!(result.status.code(), Some(17), "{switch}: {err}");
        assert!(
            err.contains("could not read the outputs store"),
            "unreadable restore store did not cause a lookup miss: {switch}: {err}"
        );
        assert_eq!(fs::read(work.0.join("counter/runs")).unwrap(), b"xx");
        assert!(!err.contains("stoop: would skip"), "{switch}: {err}");
        if switch == "STOOP_FULL" {
            assert!(
                !proof_path.exists(),
                "forced failure left a reusable proof: {err}"
            );
        } else {
            assert!(!err.contains("stoop: dropped "), "{switch}: {err}");
            assert_eq!(fs::read(proof_path).unwrap(), proof_before);
        }
    }
}

#[test]
fn probe_that_creates_a_declared_root_makes_it_differ() {
    let work = Workspace::new();
    fs::write(work.0.join(".stoopignore"), "counter\n").unwrap();
    // The marker sits in the ignored counter directory and the environment stays the same,
    // so the only change between the runs is what the probe does.
    let probe =
        "if test -e counter/make-root; then mkdir -p out && printf z > out/made; fi; printf stable";
    let flags = ["--restore", "out", "--probe", probe];
    let first = work.run(&flags, RESTORE_SCRIPT);
    passed(&first);
    assert!(
        stderr(&first).contains("stored 5 outputs"),
        "{}",
        stderr(&first)
    );
    fs::remove_dir_all(work.0.join("out")).unwrap();
    fs::write(work.0.join("counter/make-root"), b"").unwrap();
    let second = work.run(&flags, RESTORE_SCRIPT);
    passed(&second);
    assert!(
        stderr(&second).contains("output out differs"),
        "{}",
        stderr(&second)
    );
    assert!(
        !stderr(&second).contains("; restored"),
        "{}",
        stderr(&second)
    );
    assert_eq!(fs::read(work.0.join("out/made")).unwrap(), b"z");
    assert_eq!(fs::read(work.0.join("counter/runs")).unwrap(), b"xx");
}

#[test]
fn mutant_holding_the_store_lock_after_a_failed_restore_deadlocks() {
    let hash = blake3::hash(b"hi").to_hex().to_string();
    let object = format!(".stoop/outputs/v1/objects/{}/{}", &hash[..2], &hash[2..]);
    let script = format!("mkdir -p counter; if test -e counter/runs; then rm -f {object}; fi; printf x >> counter/runs; mkdir -p out; printf hi > out/a");
    let work = restore_fixture(&script, &["out"]);
    fs::remove_dir_all(work.0.join("out")).unwrap();
    fs::write(object_path(&work, b"hi"), b"ho").unwrap();
    let result = bounded_run(&work, &script, &[]);
    passed(&result);
    assert!(
        stderr(&result).contains("does not match its hash"),
        "{}",
        stderr(&result)
    );
    // The failed restore released the store lock, so capture ran, and it replaced the corrupt
    // object instead of refusing to write beside it.
    assert!(
        stderr(&result).contains("stored 2 outputs"),
        "{}",
        stderr(&result)
    );
    assert!(
        !stderr(&result).contains("not restorable"),
        "{}",
        stderr(&result)
    );
    assert_eq!(fs::read(object_path(&work, b"hi")).unwrap(), b"hi");
    assert_eq!(fs::read(work.0.join("counter/runs")).unwrap(), b"xx");
    assert_eq!(fs::read(work.0.join("out/a")).unwrap(), b"hi");
    // The next run skips from the healed store.
    fs::remove_dir_all(work.0.join("out")).unwrap();
    let skipped = bounded_run(&work, &script, &[]);
    passed(&skipped);
    assert!(
        stderr(&skipped).contains("; restored"),
        "{}",
        stderr(&skipped)
    );
    assert_eq!(fs::read(work.0.join("counter/runs")).unwrap(), b"xx");
    assert_eq!(fs::read(work.0.join("out/a")).unwrap(), b"hi");
}

#[test]
fn overdeep_present_root_runs_without_crashing() {
    let work = restore_fixture(RESTORE_SCRIPT, &["out"]);
    let mut path = work.0.join("out");
    for _ in 0..300 {
        path.push("d");
        fs::create_dir(&path).unwrap();
    }
    let result = bounded_run(&work, RESTORE_SCRIPT, &[]);
    passed(&result);
    assert!(
        stderr(&result).contains("output out differs"),
        "{}",
        stderr(&result)
    );
    assert_eq!(fs::read(work.0.join("counter/runs")).unwrap(), b"xx");
}

#[test]
fn capture_refuses_links_that_escape_through_a_chain_or_loop() {
    for (script, reason) in [
        ("mkdir out; ln -s . out/b; ln -s 'b/b/b/b/b/b/b/b/../../../../../../../../etc/passwd' out/z", "out/z is a link that leaves out"),
        ("mkdir out; ln -s . out/b; ln -s 'b/../.git' out/z", "out/z is a link that leaves out"),
        ("mkdir out; ln -s b out/a; ln -s a out/b", "out/a is a link that leaves out"),
        ("mkdir out; ln -s . out/b; ln -s 'B/B/B/../../../x' out/z", "out/z is a link whose target backs out of a name that is not a directory in out"),
    ] {
        let work = Workspace::new();
        refusal(&work, script, reason);
    }
}

#[test]
fn rehashed_manifest_with_escaping_link_chain_is_refused() {
    for links in [
        vec![("z", "/etc/passwd")],
        vec![("z", "../../escape")],
        vec![("z", ".GiT/config")],
        vec![
            ("q", "."),
            ("z", "q/q/q/q/q/q/q/q/../../../../../../../../etc/passwd"),
        ],
        vec![("q", "."), ("z", "q/../.git")],
        vec![("q", "z"), ("z", "q")],
        vec![("b", "."), ("z", "B/B/B/../../../x")],
    ] {
        let work = restore_fixture(RESTORE_SCRIPT, &["out"]);
        fs::remove_dir_all(work.0.join("out")).unwrap();
        let proof_path = work.0.join(".stoop/proofs/capture.json");
        let mut proofs: Value = serde_json::from_slice(&fs::read(&proof_path).unwrap()).unwrap();
        let mut manifest = work.manifest(&proofs["proofs"][0]);
        let entries = manifest["roots"][0]["entries"].as_array_mut().unwrap();
        for (name, target) in links {
            entries.push(json!({"path":format!("out/{name}"),"id":format!("l:{target}")}));
        }
        entries.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
        proofs["proofs"][0]["restore"]["entries"] = (entries.len() as u64).into();
        let bytes = serde_json::to_vec(&manifest).unwrap();
        let hash = blake3::hash(&bytes).to_hex().to_string();
        let shard = work.0.join(".stoop/outputs/v1/manifests").join(&hash[..2]);
        fs::create_dir_all(&shard).unwrap();
        fs::set_permissions(&shard, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(shard.join(format!("{}.json", &hash[2..])), bytes).unwrap();
        proofs["proofs"][0]["restore"]["manifest"] = format!("m-{hash}").into();
        fs::write(proof_path, serde_json::to_vec(&proofs).unwrap()).unwrap();
        expect_run(&work, &["--restore", "out"], RESTORE_SCRIPT, "manifest");
        assert!(!work.0.join("out").exists());
    }
}

fn upkeep(work: &Workspace, args: &[&str]) -> Output {
    test_stoop()
        .current_dir(&work.0)
        .args(args)
        .env_remove("STOOP_STORE")
        .env_remove("STOOP_OUTPUTS_STORE")
        .env_remove("STOOP_SYNC")
        .output()
        .unwrap()
}

fn wait_for_upkeep_child(mut child: std::process::Child) -> Output {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if std::time::Instant::now() >= deadline {
            child.kill().unwrap();
            let output = child.wait_with_output().unwrap();
            panic!("stoop did not finish: {}", stderr(&output));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[test]
fn prune_evicts_only_unreferenced_outputs_and_restore_still_skips() {
    let work = Workspace::new();
    fs::write(work.0.join(".stoopignore"), "counter\n").unwrap();
    let script = "IFS= read -r value < input; mkdir -p counter; printf x >> counter/runs; mkdir out; printf '%s' \"$value\" > out/unique; printf shared > out/shared";
    let mut values = Vec::new();
    for i in 1..=10 {
        let value = "x".repeat(i);
        fs::write(work.0.join("input"), format!("{value}\n")).unwrap();
        let result = work.invoke("run", &["--restore", "out"], script, &[("STOOP_FULL", "1")]);
        passed(&result);
        assert!(
            stderr(&result).contains("stored 3 outputs"),
            "{}",
            stderr(&result)
        );
        fs::remove_dir_all(work.0.join("out")).unwrap();
        values.push(value);
    }
    let proof_file: Value =
        serde_json::from_slice(&fs::read(work.0.join(".stoop/proofs/capture.json")).unwrap())
            .unwrap();
    assert_eq!(proof_file["proofs"].as_array().unwrap().len(), 8);
    let listed = upkeep(&work, &["ls"]);
    passed(&listed);
    let listing = String::from_utf8_lossy(&listed.stdout);
    assert!(
        listing.contains("\trestore 3 outputs 16 bytes"),
        "{listing}"
    );
    assert!(
        listing.contains("10 manifests, 11 objects, 61 bytes"),
        "{listing}"
    );

    let pruned = upkeep(&work, &["prune", "--outputs", "--grace", "0"]);
    passed(&pruned);
    assert!(
        stderr(&pruned).contains("removed 2 manifests and 2 objects"),
        "{}",
        stderr(&pruned)
    );
    for (index, value) in values.iter().enumerate() {
        assert_eq!(
            object_path(&work, value.as_bytes()).exists(),
            index >= 2,
            "{value}"
        );
    }
    assert!(object_path(&work, b"shared").exists());
    let after = upkeep(&work, &["ls"]);
    passed(&after);
    assert!(
        String::from_utf8_lossy(&after.stdout).contains("8 manifests, 9 objects, 58 bytes"),
        "{}",
        String::from_utf8_lossy(&after.stdout)
    );
    let restored = work.run(&["--restore", "out"], script);
    passed(&restored);
    assert!(
        stderr(&restored).contains("restored 3 outputs (16 bytes)"),
        "{}",
        stderr(&restored)
    );
    assert_eq!(
        fs::read(work.0.join("out/unique")).unwrap(),
        values[9].as_bytes()
    );
    assert_eq!(fs::read(work.0.join("out/shared")).unwrap(), b"shared");
    assert_eq!(
        fs::read(work.0.join("counter/runs")).unwrap(),
        b"xxxxxxxxxx"
    );
}

// Fails if pruning marks the manifests of only one proof key.
#[test]
fn mutant_marking_only_one_key_deletes_the_other_keys_outputs() {
    let work = Workspace::new();
    for (key, value) in [("first", "first"), ("second", "second")] {
        fs::write(work.0.join("input"), format!("{value}\n")).unwrap();
        let result = test_stoop()
            .current_dir(&work.0)
            .args([
                "run",
                "--key",
                key,
                "--restore",
                "out",
                "--",
                "sh",
                "-c",
                "IFS= read -r value < input; mkdir out; printf '%s' \"$value\" > out/file",
            ])
            .env_remove("STOOP_RESTORE")
            .env_remove("STOOP_OUTPUTS_STORE")
            .env_remove("STOOP_STORE")
            .env_remove("STOOP_FULL")
            .env_remove("STOOP_OFF")
            .env_remove("STOOP_SYNC")
            .env("STOOP_LEARN_VOLATILE", "0")
            .output()
            .unwrap();
        passed(&result);
        assert!(
            stderr(&result).contains("stored 2 outputs"),
            "{}",
            stderr(&result)
        );
        fs::remove_dir_all(work.0.join("out")).unwrap();
    }
    let result = upkeep(&work, &["prune", "--outputs", "--grace", "0"]);
    passed(&result);
    assert!(
        stderr(&result).contains("removed 0 manifests and 0 objects"),
        "{}",
        stderr(&result)
    );
    assert!(object_path(&work, b"first").exists());
    assert!(object_path(&work, b"second").exists());
}

// Fails if an unmarked manifest or its blob is deleted before the grace period ends.
#[test]
fn mutant_ignoring_grace_deletes_fresh_outputs() {
    let work = restore_fixture(RESTORE_SCRIPT, &["out"]);
    fs::remove_file(work.0.join(".stoop/proofs/capture.json")).unwrap();
    let result = upkeep(&work, &["prune", "--outputs"]);
    passed(&result);
    assert!(
        stderr(&result).contains("removed 0 manifests and 0 objects"),
        "{}",
        stderr(&result)
    );
    assert!(object_path(&work, b"hi").exists());
    assert!(object_path(&work, b"x").exists());
    let result = upkeep(&work, &["prune", "--outputs", "--grace", "0"]);
    passed(&result);
    assert!(
        stderr(&result).contains("removed 1 manifests and 2 objects"),
        "{}",
        stderr(&result)
    );
}

#[test]
fn prune_rejects_an_outputs_store_owned_by_another_proof_store() {
    let work = restore_fixture(RESTORE_SCRIPT, &["out"]);
    fs::write(
        work.0.join(".stoop/outputs/v1/owner"),
        b"/another/proof/store",
    )
    .unwrap();
    let result = upkeep(&work, &["prune", "--outputs", "--grace", "0"]);
    assert!(!result.status.success());
    assert!(
        stderr(&result).contains("the outputs store belongs to another proof store"),
        "{}",
        stderr(&result)
    );
    assert!(object_path(&work, b"hi").exists());
}

#[test]
fn concurrent_capture_and_prune_keep_the_new_capture_restorable() {
    use std::os::fd::AsRawFd;
    use std::time::{Duration, Instant};

    let work = restore_fixture(RESTORE_SCRIPT, &["out"]);
    fs::remove_dir_all(work.0.join("out")).unwrap();
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(work.0.join(".stoop/outputs/v1/lock"))
        .unwrap();
    let script = "mkdir out; printf value > out/a; printf x >> counter/runs; printf done > counter/capture-done; IFS= read -r signal; test \"$signal\" = go";
    let mut capture = test_stoop()
        .current_dir(&work.0)
        .args([
            "run",
            "--key",
            "capture",
            "--ignore-env",
            "STOOP_FULL",
            "--ignore-env",
            "STOOP_SHADOW",
            "--restore",
            "out",
            "--",
            "sh",
            "-c",
            script,
        ])
        .env("STOOP_FULL", "1")
        .env("STOOP_LEARN_VOLATILE", "0")
        .env_remove("STOOP_RESTORE")
        .env_remove("STOOP_STORE")
        .env_remove("STOOP_OUTPUTS_STORE")
        .env_remove("STOOP_OFF")
        .env_remove("STOOP_SYNC")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !work.0.join("counter/capture-done").exists() {
        assert!(
            capture.try_wait().unwrap().is_none(),
            "capture exited before its marker"
        );
        assert!(
            Instant::now() < deadline,
            "capture never reached its marker"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    // The forced lookup takes a shared store lock before launch. Hold the exclusive lock
    // only after its command reaches the marker, then let the command finish.
    // SAFETY: lock is a valid descriptor owned by this test.
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
    use std::io::Write;
    capture.stdin.take().unwrap().write_all(b"go\n").unwrap();
    let mut pruning = test_stoop()
        .current_dir(&work.0)
        .args(["prune", "--outputs", "--grace", "0"])
        .env_remove("STOOP_STORE")
        .env_remove("STOOP_OUTPUTS_STORE")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let blocked_until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < blocked_until {
        assert!(
            capture.try_wait().unwrap().is_none(),
            "capture published while the outputs lock was held"
        );
        assert!(
            pruning.try_wait().unwrap().is_none(),
            "prune swept while the outputs lock was held"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(lock);
    let captured = wait_for_upkeep_child(capture);
    let pruned = wait_for_upkeep_child(pruning);
    passed(&captured);
    passed(&pruned);
    assert!(
        stderr(&captured).contains("stored 2 outputs"),
        "{}",
        stderr(&captured)
    );
    fs::remove_dir_all(work.0.join("out")).unwrap();
    let restored = work.run(&["--restore", "out"], script);
    passed(&restored);
    assert!(
        stderr(&restored).contains("restored 2 outputs"),
        "prune removed the newly referenced capture: {}",
        stderr(&restored)
    );
    assert_eq!(fs::read(work.0.join("out/a")).unwrap(), b"value");
    assert_eq!(fs::read(work.0.join("counter/runs")).unwrap(), b"xx");
    let after = upkeep(&work, &["prune", "--outputs", "--grace", "0"]);
    passed(&after);
    fs::remove_dir_all(work.0.join("out")).unwrap();
    let restored_after_prune = work.run(&["--restore", "out"], script);
    passed(&restored_after_prune);
    assert!(
        stderr(&restored_after_prune).contains("restored 2 outputs"),
        "prune removed the newly referenced capture: {}",
        stderr(&restored_after_prune)
    );
    assert_eq!(fs::read(work.0.join("out/a")).unwrap(), b"value");
    assert_eq!(fs::read(work.0.join("counter/runs")).unwrap(), b"xx");
}

#[test]
fn mutant_extension_filter_skips_empty_key() {
    let work = Workspace::new();
    fs::write(work.0.join(".stoopignore"), "counter\n").unwrap();
    let script = "mkdir -p counter; printf x >> counter/runs; mkdir out; printf hi > out/a";
    let invoke = || {
        test_stoop()
            .current_dir(&work.0)
            .args([
                "run",
                "--key",
                "",
                "--restore",
                "out",
                "--",
                "sh",
                "-c",
                script,
            ])
            .env_remove("STOOP_RESTORE")
            .env_remove("STOOP_OUTPUTS_STORE")
            .env_remove("STOOP_STORE")
            .env_remove("STOOP_FULL")
            .env_remove("STOOP_OFF")
            .env_remove("STOOP_SYNC")
            .env("STOOP_LEARN_VOLATILE", "0")
            .output()
            .unwrap()
    };
    let recorded = invoke();
    passed(&recorded);
    assert!(
        stderr(&recorded).contains("stored 2 outputs"),
        "{}",
        stderr(&recorded)
    );
    assert!(work.0.join(".stoop/proofs/.json").exists());
    fs::remove_dir_all(work.0.join("out")).unwrap();
    let pruned = upkeep(&work, &["prune", "--outputs", "--grace", "0"]);
    passed(&pruned);
    assert!(
        stderr(&pruned).contains("removed 0 manifests and 0 objects"),
        "{}",
        stderr(&pruned)
    );
    let restored = invoke();
    passed(&restored);
    assert!(
        stderr(&restored).contains("restored 2 outputs"),
        "{}",
        stderr(&restored)
    );
    assert_eq!(fs::read(work.0.join("out/a")).unwrap(), b"hi");
    assert_eq!(fs::read(work.0.join("counter/runs")).unwrap(), b"x");
}

// mutant_treating_a_failed_restore_plan_as_a_hit: ignoring the missing manifest would skip.
#[test]
fn a_proof_imported_after_its_outputs_were_pruned_runs_the_command() {
    let work = Workspace::new();
    let remote = work.0.join("remote.git");
    fs::create_dir(&remote).unwrap();
    common::git(&remote, &["init", "--bare", "-q"]);
    common::git(&work.0, &["init", "-q"]);
    common::git(
        &work.0,
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );
    // An ignored restore root has no ordinary proof outputs to mask a failed restore plan.
    fs::write(work.0.join(".stoopignore"), "counter\nout\n").unwrap();
    let script = "mkdir -p counter out; printf 'run\\n' >> counter/runs; printf hi > out/a";
    let invoke = || {
        let mut command = test_stoop();
        common::clear_env(&mut command);
        command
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
                script,
            ])
            .env_remove("STOOP_RESTORE")
            .env_remove("STOOP_OUTPUTS_STORE")
            .env("STOOP_LEARN_VOLATILE", "0")
            .output()
            .unwrap()
    };
    let recorded = invoke();
    passed(&recorded);
    assert!(
        stderr(&recorded).contains("stored 2 outputs"),
        "{}",
        stderr(&recorded)
    );
    assert_eq!(fs::read(work.0.join("counter/runs")).unwrap(), b"run\n");
    assert!(work.proof()["outputs"].as_array().unwrap().is_empty());
    let saved = work.0.join("recorded-proof.json");
    fs::copy(work.0.join(".stoop/proofs/capture.json"), &saved).unwrap();
    let oid = common::git_output(&remote, &["hash-object", "-w", saved.to_str().unwrap()]);
    common::git(&remote, &["update-ref", "refs/stoop/capture", oid.trim()]);

    let forgotten = upkeep(&work, &["forget", "capture"]);
    passed(&forgotten);
    let pruned = upkeep(&work, &["prune", "--outputs", "--grace", "0"]);
    passed(&pruned);
    assert!(
        stderr(&pruned).contains("removed 1 manifests and 1 objects"),
        "{}",
        stderr(&pruned)
    );
    assert!(!object_path(&work, b"hi").exists());

    let mut pull = test_stoop();
    common::clear_env(&mut pull);
    let imported = pull
        .current_dir(&work.0)
        .args(["pull", "--sync", "git"])
        .env("GIT_ALLOW_PROTOCOL", "file")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .unwrap();
    passed(&imported);
    assert!(
        stderr(&imported).contains("pulled 1 new proofs"),
        "{}",
        stderr(&imported)
    );
    assert!(work.0.join(".stoop/proofs/capture.json").exists());
    fs::remove_dir_all(work.0.join("out")).unwrap();
    let rerun = invoke();
    passed(&rerun);
    assert!(
        !stderr(&rerun).contains("stoop: skip"),
        "{}",
        stderr(&rerun)
    );
    assert_eq!(
        fs::read(work.0.join("counter/runs")).unwrap(),
        b"run\nrun\n"
    );
    assert_eq!(fs::read(work.0.join("out/a")).unwrap(), b"hi");
}

const GUARD_SECRET: &str = "s3cr3t-value-0123456789";

fn stored_objects(work: &Workspace) -> usize {
    fn count(dir: &std::path::Path) -> usize {
        fs::read_dir(dir).map_or(0, |entries| {
            entries
                .flatten()
                .map(|entry| {
                    let path = entry.path();
                    if path.is_dir() {
                        count(&path)
                    } else {
                        1
                    }
                })
                .sum()
        })
    }
    count(&work.0.join(".stoop/outputs/v1/objects"))
}

fn guarded(work: &Workspace, script: &str, extra: &[(&str, &str)]) -> Output {
    let mut env = vec![("MY_API_TOKEN", GUARD_SECRET)];
    env.extend_from_slice(extra);
    work.invoke("run", &["--restore", "out"], script, &env)
}

#[test]
fn the_secret_guard_refuses_an_environment_secret_and_stores_no_byte() {
    let work = Workspace::new();
    // One clean file and one holding the secret: the whole proof is refused, and nothing is stored.
    let script =
        "mkdir out; printf clean > out/a; printf 'token=%s\\n' \"$MY_API_TOKEN\" > out/config";
    let output = guarded(&work, script, &[]);
    passed(&output);
    let text = stderr(&output);
    assert!(
        text.contains("not restorable: out/config was not captured because it holds the value of $MY_API_TOKEN"),
        "{text}"
    );
    assert!(
        !text.contains(GUARD_SECRET),
        "the value must never be printed: {text}"
    );
    assert!(text.contains("stoop: recorded "), "{text}");
    assert!(work.proof().get("restore").is_none());
    assert_eq!(stored_objects(&work), 0, "no byte may enter the store");

    // The proof is recorded without outputs, so it skips only while the files are in place.
    let plain = || work.invoke("run", &[], script, &[("MY_API_TOKEN", GUARD_SECRET)]);
    let again = plain();
    passed(&again);
    assert!(
        stderr(&again).contains("stoop: skip capture:"),
        "{}",
        stderr(&again)
    );
    fs::remove_dir_all(work.0.join("out")).unwrap();
    let rerun = plain();
    passed(&rerun);
    assert!(
        !stderr(&rerun).contains("stoop: skip"),
        "{}",
        stderr(&rerun)
    );

    // The control: the same run without the secret in the file is captured.
    let work = Workspace::new();
    let control = guarded(&work, "mkdir out; printf 'token=none\\n' > out/config", &[]);
    passed(&control);
    assert!(
        work.proof().get("restore").is_some(),
        "{}",
        stderr(&control)
    );
    assert!(stored_objects(&work) > 0);
}

#[test]
fn the_secret_guard_refuses_a_credentials_file_by_name_unless_the_path_is_allowed() {
    let script = "mkdir out; printf 'A=1\\n' > out/.env";
    let work = Workspace::new();
    let refused = guarded(&work, script, &[]);
    passed(&refused);
    assert!(
        stderr(&refused).contains(
            "not restorable: out/.env was not captured because it is an environment file"
        ),
        "{}",
        stderr(&refused)
    );
    assert!(work.proof().get("restore").is_none());
    assert_eq!(stored_objects(&work), 0);

    let work = Workspace::new();
    let allowed = guarded(&work, script, &[("STOOP_CAPTURE_ALLOW", "out/.env")]);
    passed(&allowed);
    assert!(
        work.proof().get("restore").is_some(),
        "{}",
        stderr(&allowed)
    );

    // An allowance names one path; another file in the same root is still refused.
    let work = Workspace::new();
    let other = guarded(
        &work,
        "mkdir out; printf 'A=1\\n' > out/.env; printf 'B=2\\n' > out/.npmrc",
        &[("STOOP_CAPTURE_ALLOW", "out/.env")],
    );
    passed(&other);
    assert!(
        stderr(&other).contains("out/.npmrc was not captured because it is a credentials file"),
        "{}",
        stderr(&other)
    );
    assert!(work.proof().get("restore").is_none());
}

#[test]
fn the_secret_guard_refuses_a_private_key_and_captures_a_public_one() {
    let work = Workspace::new();
    let private = format!(
        "mkdir out; printf '%s\\n%s\\n' '-----BEGIN {} KEY-----' 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC' > out/k",
        "RSA PRIVATE"
    );
    let refused = guarded(&work, &private, &[]);
    passed(&refused);
    assert!(
        stderr(&refused).contains("out/k was not captured because it holds a PEM private key"),
        "{}",
        stderr(&refused)
    );
    assert!(work.proof().get("restore").is_none());

    let work = Workspace::new();
    let public = guarded(
        &work,
        "mkdir out; printf '%s\\n' '-----BEGIN PUBLIC KEY-----' > out/k",
        &[],
    );
    passed(&public);
    assert!(work.proof().get("restore").is_some(), "{}", stderr(&public));

    // The control: the marker alone, as in a file that parses PEM, is not a key.
    let work = Workspace::new();
    let marker = format!(
        "mkdir out; printf '%s\\n' '-----BEGIN {} KEY-----' > out/k",
        "RSA PRIVATE"
    );
    let alone = guarded(&work, &marker, &[]);
    passed(&alone);
    assert!(work.proof().get("restore").is_some(), "{}", stderr(&alone));
}

#[test]
fn stoop_secret_env_names_a_variable_the_guard_would_not_otherwise_know() {
    let script = "mkdir out; printf '%s\\n' \"$BUILD_FLAVOUR\" > out/flavour";
    let work = Workspace::new();
    let unnamed = guarded(&work, script, &[("BUILD_FLAVOUR", "very-private-flavour")]);
    passed(&unnamed);
    assert!(
        work.proof().get("restore").is_some(),
        "{}",
        stderr(&unnamed)
    );

    let work = Workspace::new();
    let named = guarded(
        &work,
        script,
        &[
            ("BUILD_FLAVOUR", "very-private-flavour"),
            ("STOOP_SECRET_ENV", "BUILD_FLAVOUR"),
        ],
    );
    passed(&named);
    assert!(
        stderr(&named)
            .contains("out/flavour was not captured because it holds the value of $BUILD_FLAVOUR"),
        "{}",
        stderr(&named)
    );
    assert!(work.proof().get("restore").is_none());
}

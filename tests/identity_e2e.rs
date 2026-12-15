#![cfg(target_os = "linux")]

mod support;

use std::path::PathBuf;
use std::process::Output;
use support::ClearStoopEnv;

struct Case(PathBuf);
impl Case {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("stoop-identity-{}-{name}", std::process::id()));
        std::fs::create_dir_all(path.join("root")).unwrap();
        std::fs::write(path.join("root/input"), "first").unwrap();
        Self(path)
    }
    fn run(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut command = support::stoop();
        command.clear_stoop_env().current_dir(self.0.join("root"));
        command.env("STOOP_STORE", self.0.join("store"));
        command.env("STOOP_LEARN_VOLATILE", "0");
        command.env_remove("GITHUB_ACTIONS");
        command.args(args);
        for (name, value) in env {
            command.env(name, value);
        }
        command.output().unwrap()
    }
}
impl Drop for Case {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}
fn assert_recorded(out: &Output) {
    assert!(out.status.success(), "{}", stderr(out));
    assert!(stderr(out).contains("stoop: recorded "), "{}", stderr(out));
}
fn assert_skipped(out: &Output) {
    assert!(out.status.success(), "{}", stderr(out));
    assert!(stderr(out).contains("stoop: skip"), "{}", stderr(out));
}

#[test]
fn shards_and_declared_variables_partition_recorded_passes() {
    let c = Case::new("shards");
    let args = [
        "run",
        "--observer",
        "ptrace",
        "--identity-env",
        "TEST_SHARD",
        "--identity-env",
        "TEST_SHARD",
        "--",
        "cat",
        "input",
    ];
    let one = [
        ("STOOP_MATRIX", "{\"os\":\"linux\",\"shard\":1}"),
        ("TEST_SHARD", "one"),
    ];
    let same = [
        ("STOOP_MATRIX", "{ \"shard\":1, \"os\":\"linux\" }"),
        ("TEST_SHARD", "one"),
    ];
    let two = [
        ("STOOP_MATRIX", "{\"shard\":2,\"os\":\"linux\"}"),
        ("TEST_SHARD", "one"),
    ];
    let changed = [
        ("STOOP_MATRIX", "{\"shard\":1,\"os\":\"linux\"}"),
        ("TEST_SHARD", "two"),
    ];
    assert_recorded(&c.run(&args, &one));
    assert_skipped(&c.run(&args, &same));
    assert_recorded(&c.run(&args, &two));
    assert_recorded(&c.run(&args, &changed));
    std::fs::write(c.0.join("root/input"), "changed").unwrap();
    let output = c.run(&args, &one);
    assert!(
        output.status.success() && !stderr(&output).contains("stoop: skip"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn declarations_are_order_independent_and_do_not_store_values() {
    let c = Case::new("declarations");
    let a = [
        "run",
        "--observer",
        "ptrace",
        "--identity-env",
        "TEST_ALPHA",
        "--",
        "cat",
        "input",
    ];
    let b = [
        "run",
        "--observer",
        "ptrace",
        "--identity-env",
        "TEST_BETA",
        "--identity-env",
        "TEST_ALPHA",
        "--",
        "cat",
        "input",
    ];
    let env_a = [
        ("STOOP_IDENTITY_ENV", "TEST_BETA\nTEST_ALPHA\n"),
        ("TEST_ALPHA", "value-for-alpha-123"),
        ("TEST_BETA", "value-for-beta-456"),
    ];
    let env_b = [
        ("TEST_ALPHA", "value-for-alpha-123"),
        ("TEST_BETA", "value-for-beta-456"),
    ];
    assert_recorded(&c.run(&a, &env_a));
    assert_skipped(&c.run(&b, &env_b));
    fn scan(path: &std::path::Path) {
        if let Ok(entries) = std::fs::read_dir(path) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    scan(&path);
                } else if let Ok(bytes) = std::fs::read(path) {
                    assert!(!bytes
                        .windows(b"value-for-alpha-123".len())
                        .any(|w| w == b"value-for-alpha-123"));
                    assert!(!bytes
                        .windows(b"value-for-beta-456".len())
                        .any(|w| w == b"value-for-beta-456"));
                }
            }
        }
    }
    scan(&c.0.join("store"));
}

#[test]
fn invalid_identity_executes_without_recording_and_explain_misses() {
    let c = Case::new("invalid");
    for (args, env) in [
        (
            vec![
                "run",
                "--identity-env",
                "GITHUB_RUN_ID",
                "--",
                "printf",
                "plain",
            ],
            vec![],
        ),
        (
            vec!["run", "--", "printf", "plain"],
            vec![("STOOP_MATRIX", "not-json")],
        ),
        (
            vec!["run", "--", "printf", "plain"],
            vec![("STOOP_IDENTITY_ENV", "BAD-NAME")],
        ),
    ] {
        let output = c.run(&args, &env);
        assert!(output.status.success(), "{}", stderr(&output));
        assert_eq!(output.stdout, b"plain");
        assert!(!stderr(&output).contains("stoop: recorded"));
    }
    let out = c.run(
        &[
            "explain",
            "--identity-env",
            "STOOP_FULL",
            "--",
            "printf",
            "plain",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
}

#[test]
fn shell_script_keys_include_dimensions_arguments_and_body() {
    let c = Case::new("shell");
    let script = c.0.join("script.sh");
    std::fs::write(&script, "printf '%s' \"$1\"\n").unwrap();
    let script = script.to_str().unwrap();
    let args = [
        "sh",
        "--observer",
        "ptrace",
        "--identity-env",
        "TEST_SHARD",
        "--",
        script,
        "arg",
    ];
    let first = [("TEST_SHARD", "one"), ("STOOP_MATRIX", "1")];
    assert_recorded(&c.run(&args, &first));
    assert_skipped(&c.run(&args, &first));
    assert_recorded(&c.run(&args, &[("TEST_SHARD", "two"), ("STOOP_MATRIX", "1")]));
    let changed_args = [
        "sh",
        "--observer",
        "ptrace",
        "--identity-env",
        "TEST_SHARD",
        "--",
        script,
        "other",
    ];
    assert_recorded(&c.run(&changed_args, &first));
    std::fs::write(script, "printf 'changed:%s' \"$1\"\n").unwrap();
    assert_recorded(&c.run(&args, &first));
}

#[test]
fn malformed_identity_never_bypasses_output_validation() {
    let c = Case::new("invalid-restore");
    let script = c.0.join("script.sh");
    std::fs::write(&script, "touch ran\n").unwrap();
    let env = [("STOOP_MATRIX", "not-json")];
    let run = c.run(
        &["run", "--restore", "../outside", "--", "touch", "ran"],
        &env,
    );
    assert_eq!(run.status.code(), Some(2), "{}", stderr(&run));
    assert!(!c.0.join("root/ran").exists());
    let shell = c.run(
        &[
            "sh",
            "--restore",
            "../outside",
            "--",
            script.to_str().unwrap(),
        ],
        &env,
    );
    assert_eq!(shell.status.code(), Some(2), "{}", stderr(&shell));
    assert!(!c.0.join("root/ran").exists());
    let explain = c.run(
        &["explain", "--restore", "../outside", "--", "touch", "ran"],
        &env,
    );
    assert_eq!(explain.status.code(), Some(2), "{}", stderr(&explain));
    assert!(!c.0.join("root/ran").exists());
}

#[test]
fn malformed_shell_identity_executes_without_a_pass() {
    let c = Case::new("shell-invalid");
    let script = c.0.join("script.sh");
    std::fs::write(&script, "printf plain\n").unwrap();
    let args = ["sh", "--", script.to_str().unwrap()];
    let out = c.run(&args, &[("STOOP_MATRIX", "invalid")]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(out.stdout, b"plain");
    assert!(!stderr(&out).contains("stoop: recorded"));
}

#[test]
fn explicit_key_still_cannot_cross_matrix_shards() {
    let c = Case::new("named");
    let args = [
        "run",
        "--observer",
        "ptrace",
        "--key",
        "fixed",
        "--",
        "cat",
        "input",
    ];
    assert_recorded(&c.run(&args, &[("STOOP_MATRIX", "1")]));
    assert_skipped(&c.run(&args, &[("STOOP_MATRIX", "1")]));
    assert_recorded(&c.run(&args, &[("STOOP_MATRIX", "2")]));
}

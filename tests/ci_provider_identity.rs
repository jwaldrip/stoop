//! A project namespace authorizes remote storage. It must not leak per-run
//! metadata into the command identity used to find a proof within the project.
use std::path::{Path, PathBuf};
use std::process::Command;

struct Root(PathBuf);
impl Drop for Root {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn key(dir: &Path, provider: &str, run: &str, shard: &str, locked: bool) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_stoop"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("STOOP_") {
            command.env_remove(name);
        }
    }
    command
        .current_dir(dir)
        .env("STOOP_REPORT", "off")
        .env("STOOP_MATRIX", shard)
        .env(provider, "true")
        .env(
            match provider {
                "GITHUB_ACTIONS" => "GITHUB_RUN_ID",
                "GITLAB_CI" => "CI_PIPELINE_ID",
                "CIRCLECI" => "CIRCLE_WORKFLOW_ID",
                "BUILDKITE" => "BUILDKITE_BUILD_ID",
                _ => unreachable!(),
            },
            run,
        )
        .args(["explain", "--root", "..", "--", "cargo", "test"]);
    if locked {
        command.arg("--locked");
    }
    let result = command.output().unwrap();
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert_eq!(result.status.code(), Some(1), "{stderr}");
    stderr
        .lines()
        .find_map(|line| {
            line.strip_prefix("stoop: would run ")?
                .split_once(':')
                .map(|(key, _)| key.to_string())
        })
        .expect(&stderr)
}

#[test]
fn parallel_shards_of_one_command_get_their_own_keys() {
    let temp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    let root = Root(temp.join(format!("stoop-shard-identity-{}", std::process::id())));
    std::fs::create_dir(&root.0).unwrap();
    let key = |index_name: &str, total_name: &str, index: &str, total: &str, matrix: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_stoop"));
        command
            .current_dir(&root.0)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", &root.0)
            .env("CI", "true")
            .env("STOOP_REPORT", "off")
            .env(index_name, index)
            .env(total_name, total)
            .args(["explain", "--root", ".", "--", "cargo", "test"]);
        if !matrix.is_empty() {
            command.env("STOOP_MATRIX", matrix);
        }
        let result = command.output().unwrap();
        let stderr = String::from_utf8(result.stderr).unwrap();
        stderr
            .lines()
            .find_map(|line| line.strip_prefix("stoop: would run ")?.split_once(':'))
            .map(|(key, _)| key.to_owned())
            .expect(&stderr)
    };
    for (index, total) in [
        ("CI_NODE_INDEX", "CI_NODE_TOTAL"),
        ("CIRCLE_NODE_INDEX", "CIRCLE_NODE_TOTAL"),
        ("BUILDKITE_PARALLEL_JOB", "BUILDKITE_PARALLEL_JOB_COUNT"),
    ] {
        assert_ne!(
            key(index, total, "0", "2", ""),
            key(index, total, "1", "2", ""),
            "{index}"
        );
        // Splitting differently is other work.
        assert_ne!(
            key(index, total, "1", "2", ""),
            key(index, total, "1", "3", "")
        );
        // A job that is not split keeps the key it always had.
        assert_eq!(
            key(index, total, "0", "1", ""),
            key(index, total, "7", "1", "")
        );
        // An explicit matrix wins.
        assert_eq!(
            key(index, total, "0", "2", r#"{"leg":1}"#),
            key(index, total, "1", "2", r#"{"leg":1}"#)
        );
    }
}

#[test]
fn runner_metadata_and_absolute_checkout_location_do_not_partition_default_store_keys() {
    // Windows runners can give TEMP an 8.3 alias. Start the two checkouts
    // under the same physical path spelling used to resolve --root.
    let temp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    let root = Root(temp.join(format!("stoop-provider-identity-{}", std::process::id())));
    std::fs::create_dir(&root.0).unwrap();
    let a = root.0.join("first/src");
    let b = root.0.join("elsewhere/src");
    let c = root.0.join("elsewhere/tests");
    for dir in [&a, &b, &c] {
        std::fs::create_dir_all(dir).unwrap();
    }
    for provider in ["GITHUB_ACTIONS", "GITLAB_CI", "CIRCLECI", "BUILDKITE"] {
        let baseline = key(&a, provider, "100", "", false);
        assert_eq!(baseline, key(&b, provider, "101", "", false));
        assert_ne!(baseline, key(&c, provider, "101", "", false));
        assert_ne!(baseline, key(&b, provider, "101", "", true));
        let one = key(&a, provider, "100", r#"{"shard":1}"#, false);
        assert_eq!(one, key(&b, provider, "101", r#"{ "shard": 1 }"#, false));
        assert_ne!(one, key(&b, provider, "101", r#"{"shard":2}"#, false));
    }
}

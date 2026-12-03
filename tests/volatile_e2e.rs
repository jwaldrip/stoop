//! Volatile environment variables, end to end through the real recorder and binary. Tracing needs
//! Linux, so these only run there.
#![cfg(target_os = "linux")]

mod support;

use std::fs;
use std::path::PathBuf;
use std::process::Command;

const SCRIPT: &str = "cat in.txt > /dev/null";

struct Ws {
    root: PathBuf,
}

impl Ws {
    fn new(name: &str) -> Ws {
        let root =
            std::env::temp_dir().join(format!("stoop-volatile-e2e-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("repo/.git")).unwrap();
        for args in [
            vec!["init", "-q", "-b", "feature"],
            vec![
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/main",
            ],
        ] {
            let output = Command::new("git")
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", &root)
                .current_dir(root.join("repo"))
                .args(&args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        fs::write(root.join("repo/in.txt"), "one").unwrap();
        Ws { root }
    }

    fn repo(&self) -> PathBuf {
        self.root.join("repo")
    }

    fn store(&self) -> PathBuf {
        self.root.join("store")
    }

    /// Run stoop in the repository with `env` set. Returns (exit code, stderr).
    fn stoop(&self, env: &[(&str, &str)], args: &[&str]) -> (i32, String) {
        let mut command = support::stoop();
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.repo())
            .args(args)
            .current_dir(self.repo())
            .env("STOOP_STORE", self.store())
            .env_remove("STOOP_FULL")
            .env_remove("STOOP_OFF")
            .env_remove("STOOP_LEARN_VOLATILE")
            .env_remove("GITHUB_ACTIONS")
            .env_remove("RUNNER_TEMP")
            .env_remove("STOOP_MATRIX")
            .env_remove("STOOP_SYNC")
            .env_remove("STOOP_SYNC_WRITE")
            .env_remove("STOOP_ENV_SALT")
            .env_remove("CI_COMMIT_SHA")
            .env_remove("CI_JOB_ID")
            .env_remove("NODE_ENV")
            .env_remove("SESSION_MARK_LEARN")
            .env_remove("JENKINS_URL")
            .env_remove("JENKINS_HOME")
            .env_remove("TEAMCITY_VERSION")
            .env_remove("TF_BUILD")
            .env_remove("STY")
            .env_remove("BUILD_NUMBER")
            .env_remove("SOURCE_DATE_EPOCH")
            .env_remove("NAMESPACE_GITHUB_RUNTIME")
            .env_remove("NSC_VM_ID")
            .env_remove("NSC_INSTANCE_ID")
            .env_remove("NSC_INSTANCE_URL");
        for (name, value) in env {
            command.env(name, value);
        }
        // Hooks keep the volatility policy; whole-command proofs use relevance instead.
        if args.first() == Some(&"run") || args.first() == Some(&"explain") {
            command.args(["stoop-shell", "{changed}"]);
        }
        let out = command.output().unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// `stoop run` of the shared script under key `v`, with `env` set.
    fn run(&self, env: &[(&str, &str)]) -> String {
        self.stoop(
            env,
            &["run", "--root", ".", "--key", "v", "--", "sh", "-c", SCRIPT],
        )
        .1
    }

    fn proof_path(&self) -> PathBuf {
        fs::read_dir(self.store().join("proofs"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "json")
            })
            .unwrap()
    }

    fn proof_key(&self) -> String {
        self.proof_path()
            .file_stem()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned()
    }

    /// The `env_excluded` names of the newest proof stored under key `v`.
    fn stored_excluded(&self) -> Vec<String> {
        let bytes = fs::read(self.proof_path()).unwrap();
        let file: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        file["proofs"][0]["env_excluded"]
            .as_array()
            .map(|names| {
                names
                    .iter()
                    .map(|name| name.as_str().unwrap().to_string())
                    .collect()
            })
            .unwrap_or_default()
    }
}

fn skipped(stderr: &str) -> bool {
    stderr.contains("stoop: skip")
}

/// A value that is opaque (it mixes letters and digits) and different for each `i`.
fn opaque(i: u64) -> String {
    format!("c0ffee{i:08x}")
}

#[test]
fn learned_overlap_rerecords_after_a_marker_curated_proof() {
    let w = Ws::new("marker-learned-transition");
    let run = |i, marker, full| {
        let id = opaque(i);
        let mut env = vec![("NSC_VM_ID", id.as_str())];
        if marker {
            env.push(("NAMESPACE_GITHUB_RUNTIME", "1"));
        }
        if full {
            env.push(("STOOP_FULL", "1"));
        }
        let (status, stderr) = w.stoop(
            &env,
            &[
                "run",
                "--root",
                ".",
                "--key",
                "v",
                "--ignore-env",
                "NAMESPACE_GITHUB_RUNTIME",
                "--",
                "sh",
                "-c",
                SCRIPT,
            ],
        );
        assert_eq!(status, 0, "{stderr}");
        stderr
    };
    for i in 0..4 {
        let output = run(i, false, false);
        assert!(!skipped(&output), "{output}");
    }
    // Keep the learned state, but make the marker-curated proof the only candidate.
    fs::remove_file(w.proof_path()).unwrap();

    let marker = run(4, true, true);
    assert!(marker.contains("recorded"), "{marker}");
    let read_proof = || {
        let bytes = fs::read(w.proof_path()).unwrap();
        let file: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        file["proofs"][0].clone()
    };
    let curated = read_proof();
    assert!(curated["env_excluded"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("NSC_VM_ID")));
    assert_eq!(curated["env_learned"], serde_json::json!([]));

    let learned = run(5, false, false);
    assert!(!skipped(&learned), "{learned}");
    assert!(learned.contains("env exclusions changed"), "{learned}");
    assert!(learned.contains("recorded"), "{learned}");
    let proof = read_proof();
    assert!(proof["env_excluded"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("NSC_VM_ID")));
    assert_eq!(proof["env_learned"], serde_json::json!(["NSC_VM_ID"]));
}

#[test]
fn a_curated_ci_commit_sha_does_not_defeat_a_skip() {
    let w = Ws::new("ci-sha");
    let first = w.run(&[("CI_COMMIT_SHA", "1111111")]);
    assert!(first.contains("recorded"), "{first}");
    let second = w.run(&[("CI_COMMIT_SHA", "2222222")]);
    assert!(skipped(&second), "{second}");
}

#[test]
fn the_recorder_stores_the_names_it_excluded() {
    let w = Ws::new("stored");
    w.run(&[("CI_COMMIT_SHA", "1111111")]);
    assert!(
        w.stored_excluded().contains(&"CI_COMMIT_SHA".to_string()),
        "{:?}",
        w.stored_excluded()
    );
}

#[test]
fn a_behavioural_flag_still_forces_a_rerun() {
    let w = Ws::new("flag");
    w.run(&[("NODE_ENV", "test")]);
    let second = w.run(&[("NODE_ENV", "production")]);
    assert!(!skipped(&second), "{second}");
}

#[test]
fn a_name_the_command_text_mentions_still_counts() {
    let w = Ws::new("mention");
    let script = "cat in.txt > /dev/null; echo $CI_COMMIT_SHA > /dev/null";
    let run = |sha: &str| {
        w.stoop(
            &[("CI_COMMIT_SHA", sha)],
            &["run", "--root", ".", "--key", "v", "--", "sh", "-c", script],
        )
        .1
    };
    run("1111111");
    let second = run("2222222");
    assert!(!skipped(&second), "{second}");
}

#[test]
fn env_forces_a_curated_name_to_count() {
    let w = Ws::new("forced");
    let run = |sha: &str| {
        w.stoop(
            &[("CI_COMMIT_SHA", sha)],
            &[
                "run",
                "--root",
                ".",
                "--key",
                "v",
                "--env",
                "CI_COMMIT_SHA",
                "--",
                "sh",
                "-c",
                SCRIPT,
            ],
        )
        .1
    };
    run("1111111");
    let second = run("2222222");
    assert!(!skipped(&second), "{second}");
}

#[test]
fn explain_names_each_curated_exclusion_with_its_reason() {
    let w = Ws::new("explain");
    let (_, stderr) = w.stoop(
        &[("CI_COMMIT_SHA", "1111111")],
        &[
            "explain", "--root", ".", "--key", "v", "--", "sh", "-c", SCRIPT,
        ],
    );
    assert!(
        stderr.contains("stoop: ignoring env CI_COMMIT_SHA: GitLab per-commit value"),
        "{stderr}"
    );
}

#[test]
fn a_learned_name_is_ignored_from_its_fourth_run_and_skips_on_the_fifth() {
    let w = Ws::new("learn");
    let mut stderrs = Vec::new();
    for i in 0..5 {
        stderrs.push(w.run(&[("SESSION_MARK_LEARN", &opaque(i))]));
    }
    for (i, stderr) in stderrs.iter().enumerate().take(3) {
        assert!(!skipped(stderr), "run {}: {stderr}", i + 1);
    }
    assert!(
        stderrs[3].contains(
            "stoop: ignoring env SESSION_MARK_LEARN: changes on every run (learned after 4 runs)"
        ),
        "{}",
        stderrs[3]
    );
    assert!(skipped(&stderrs[4]), "{}", stderrs[4]);
}

#[test]
fn a_value_that_returns_after_learning_is_counted_again_and_never_learned_again() {
    let w = Ws::new("revoke");
    for i in 0..4 {
        w.run(&[("SESSION_MARK_LEARN", &opaque(i))]);
    }
    let back = w.run(&[("SESSION_MARK_LEARN", &opaque(0))]);
    // The back run may skip: proof 0 recorded this exact value with the same inputs, so that skip
    // is sound. What must hold is that the value counts again, and that fresh values still count.
    assert!(
        back.contains("counting env SESSION_MARK_LEARN again"),
        "{back}"
    );
    for i in 10..14 {
        let stderr = w.run(&[("SESSION_MARK_LEARN", &opaque(i))]);
        assert!(!skipped(&stderr), "{stderr}");
    }
}

#[test]
fn a_repeat_on_a_skipped_run_blocks_learning() {
    // a, b, a (a skip: it matches the first proof), c, d. The repeat of a must be seen, so the
    // name is not learned at d, and a fresh e must still count.
    let w = Ws::new("skip-repeat");
    let a = opaque(0);
    let b = opaque(1);
    let c = opaque(2);
    let d = opaque(3);
    let e = opaque(4);
    let mark = |value: &str| w.run(&[("SESSION_MARK_LEARN", value)]);
    assert!(mark(&a).contains("recorded"));
    assert!(mark(&b).contains("recorded"));
    assert!(
        skipped(&mark(&a)),
        "the repeat must skip against the first proof"
    );
    assert!(mark(&c).contains("recorded"));
    assert!(mark(&d).contains("recorded"));
    let after = mark(&e);
    assert!(!skipped(&after), "a learned name would skip here: {after}");
}

#[test]
fn no_learn_volatile_turns_learning_off() {
    let w = Ws::new("no-learn");
    let run = |i: u64| {
        w.stoop(
            &[("SESSION_MARK_LEARN", &opaque(i))],
            &[
                "run",
                "--root",
                ".",
                "--key",
                "v",
                "--no-learn-volatile",
                "--",
                "sh",
                "-c",
                SCRIPT,
            ],
        )
        .1
    };
    for i in 0..4 {
        run(i);
    }
    assert!(!skipped(&run(4)));
}

#[test]
fn stoop_learn_volatile_zero_turns_learning_off() {
    let w = Ws::new("env-off");
    for i in 0..4 {
        w.run(&[
            ("SESSION_MARK_LEARN", &opaque(i)),
            ("STOOP_LEARN_VOLATILE", "0"),
        ]);
    }
    let fifth = w.run(&[
        ("SESSION_MARK_LEARN", &opaque(4)),
        ("STOOP_LEARN_VOLATILE", "0"),
    ]);
    assert!(!skipped(&fifth), "{fifth}");
}

#[test]
fn forget_volatile_resets_what_was_learned() {
    let w = Ws::new("forget");
    for i in 0..5 {
        w.run(&[("SESSION_MARK_LEARN", &opaque(i))]);
    }
    let key = w.proof_key();
    let (code, stderr) = w.stoop(&[], &["forget", "--volatile", "--root", ".", &key]);
    assert_eq!(code, 0, "{stderr}");
    let after = w.run(&[("SESSION_MARK_LEARN", &opaque(5))]);
    assert!(!skipped(&after), "{after}");
}

#[test]
fn ls_lists_the_excluded_names_of_each_proof() {
    let w = Ws::new("ls");
    w.run(&[("CI_COMMIT_SHA", "1111111")]);
    let out = support::stoop()
        .args(["ls", "--root", "."])
        .current_dir(w.repo())
        .env("STOOP_STORE", w.store())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("ignores CI_COMMIT_SHA"), "{stdout}");
}

#[test]
fn a_damaged_learner_state_warns_and_counts_everything() {
    let w = Ws::new("damaged");
    fs::create_dir_all(w.store()).unwrap();
    fs::write(w.store().join("volatile-v1.json"), b"{not json").unwrap();
    let stderr = w.run(&[("SESSION_MARK_LEARN", &opaque(0))]);
    assert!(stderr.contains("volatile env records"), "{stderr}");
    assert!(stderr.contains("recorded"), "{stderr}");
}

#[test]
fn a_learned_name_whose_value_stops_looking_like_an_id_is_counted_again() {
    let w = Ws::new("plain-after-learning");
    for i in 0..4 {
        w.run(&[("SESSION_MARK_LEARN", &opaque(i))]);
    }
    let plain = w.run(&[("SESSION_MARK_LEARN", "production")]);
    assert!(!skipped(&plain), "{plain}");
    assert!(
        plain.contains("counting env SESSION_MARK_LEARN again"),
        "{plain}"
    );
}

#[test]
fn an_unset_learned_name_counts() {
    let w = Ws::new("unset-after-learning");
    for i in 0..4 {
        w.run(&[("SESSION_MARK_LEARN", &opaque(i))]);
    }
    let unset = w.run(&[]);
    assert!(!skipped(&unset), "{unset}");
}

#[test]
fn forgetting_the_learning_stops_an_old_exclusion_from_matching() {
    let w = Ws::new("forget-exclusion");
    for i in 0..4 {
        w.run(&[("SESSION_MARK_LEARN", &opaque(i))]);
    }
    let key = w.proof_key();
    let (code, stderr) = w.stoop(&[], &["forget", "--volatile", "--root", ".", &key]);
    assert_eq!(code, 0, "{stderr}");
    let after = w.run(&[]);
    assert!(!skipped(&after), "{after}");
}

#[test]
fn source_date_epoch_is_never_learned() {
    let w = Ws::new("epoch");
    for i in 0..6u64 {
        let stderr = w.run(&[("SOURCE_DATE_EPOCH", &format!("{}", 1_700_000_000 + i))]);
        assert!(!skipped(&stderr), "run {}: {stderr}", i + 1);
    }
}

#[test]
fn build_number_counts_outside_its_provider() {
    let w = Ws::new("build-number");
    w.run(&[("BUILD_NUMBER", "101")]);
    let second = w.run(&[("BUILD_NUMBER", "102")]);
    assert!(!skipped(&second), "{second}");
}

#[test]
fn build_number_is_excluded_under_jenkins() {
    let w = Ws::new("build-number-jenkins");
    w.run(&[
        ("BUILD_NUMBER", "101"),
        ("JENKINS_URL", "https://ci.example/"),
    ]);
    let second = w.run(&[
        ("BUILD_NUMBER", "102"),
        ("JENKINS_URL", "https://ci.example/"),
    ]);
    assert!(skipped(&second), "{second}");
}

#[test]
fn a_curated_name_that_appears_between_runs_stops_the_skip_until_it_is_recorded() {
    let w = Ws::new("curated-appears");
    w.run(&[]);
    let appears = w.run(&[("CI_JOB_ID", "1001")]);
    assert!(!skipped(&appears), "{appears}");
    let recorded = w.run(&[("CI_JOB_ID", "1002")]);
    assert!(skipped(&recorded), "{recorded}");
}

#[test]
fn a_curated_name_that_disappears_between_runs_stops_the_skip_until_it_is_recorded() {
    let w = Ws::new("curated-disappears");
    w.run(&[("CI_JOB_ID", "1001")]);
    let gone = w.run(&[]);
    assert!(!skipped(&gone), "{gone}");
    let recorded = w.run(&[]);
    assert!(skipped(&recorded), "{recorded}");
}

#[test]
fn build_number_is_excluded_under_jenkins_home_without_a_root_url() {
    let w = Ws::new("build-number-jenkins-home");
    w.run(&[
        ("BUILD_NUMBER", "101"),
        ("JENKINS_HOME", "/var/lib/jenkins"),
    ]);
    let second = w.run(&[
        ("BUILD_NUMBER", "102"),
        ("JENKINS_HOME", "/var/lib/jenkins"),
    ]);
    assert!(skipped(&second), "{second}");
}

#[test]
fn a_learned_name_that_holds_a_plain_value_is_learned_again_after_four_fresh_values() {
    let w = Ws::new("relearn-after-plain");
    for i in 0..4 {
        w.run(&[("SESSION_MARK_LEARN", &opaque(i))]);
    }
    let plain = w.run(&[("SESSION_MARK_LEARN", "production")]);
    assert!(
        plain.contains("counting env SESSION_MARK_LEARN again"),
        "{plain}"
    );
    for i in 4..7 {
        let stderr = w.run(&[("SESSION_MARK_LEARN", &opaque(i))]);
        assert!(
            !stderr.contains("ignoring env SESSION_MARK_LEARN"),
            "run {}: {stderr}",
            i + 1
        );
    }
    let learned = w.run(&[("SESSION_MARK_LEARN", &opaque(7))]);
    assert!(
        learned.contains("ignoring env SESSION_MARK_LEARN"),
        "{learned}"
    );
}

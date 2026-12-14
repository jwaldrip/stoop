//! Volatile environment variables, end to end through the real recorder and binary. Tracing needs
//! Linux, so these only run there.
#![cfg(target_os = "linux")]

mod support;

use std::fs;
use std::path::PathBuf;

const SCRIPT: &str = "cat in.txt > /dev/null";

struct Ws {
    root: PathBuf,
}

impl Ws {
    fn new(name: &str) -> Ws {
        let root =
            std::env::temp_dir().join(format!("stoop-volatile-e2e-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("repo")).unwrap();
        support::git(&root.join("repo"), &["init", "-q"]);
        fs::write(root.join("repo/in.txt"), "one").unwrap();
        support::git(&root.join("repo"), &["add", "--", "in.txt"]);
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
            .args(args)
            .current_dir(self.repo())
            .env("STOOP_STORE", self.store())
            // The historical switch is accepted but the relevance rule is now the default.
            .env("STOOP_ENV_SCAN_ALL", "1")
            .env_remove("STOOP_ENV_COUNT_ALL")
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

    fn stored_ignored(&self) -> Vec<String> {
        let bytes = fs::read(self.store().join("proofs/v.json")).unwrap();
        let file: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        file["proofs"][0]["env_relevance"]["ignored"]
            .as_array()
            .unwrap()
            .iter()
            .map(|name| name.as_str().unwrap().to_string())
            .collect()
    }

    fn history(&self, name: &str) -> serde_json::Value {
        fs::read(self.store().join("volatile-v1.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .map(|file| file["keys"]["v"]["names"][name].clone())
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
fn a_file_mentioned_name_counts_even_when_curated_or_learned() {
    let w = Ws::new("marker-learned-transition");
    fs::write(w.repo().join("in.txt"), "NSC_VM_ID\n").unwrap();
    let run = |i, marker, full| {
        let id = opaque(i);
        let mut env = vec![("NSC_VM_ID", id.as_str()), ("STOOP_ENABLE_CI_ENV", "1")];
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
    assert!(w.history("NSC_VM_ID")["learned"].is_number());
    let marker = run(4, true, true);
    assert!(marker.contains("stoop: recorded "), "{marker}");
    let bytes = fs::read(w.store().join("proofs/v.json")).unwrap();
    let file: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        file["proofs"][0]["env_relevance"]["reasons"]["NSC_VM_ID"],
        "named in file in.txt"
    );
    let learned = run(5, false, false);
    assert!(
        !skipped(&learned) && learned.contains("env `NSC_VM_ID` changed"),
        "{learned}"
    );
}

#[test]
fn a_curated_ci_commit_sha_does_not_defeat_a_skip() {
    let w = Ws::new("ci-sha");
    let first = w.run(&[("CI_COMMIT_SHA", "1111111")]);
    assert!(first.contains("stoop: recorded "), "{first}");
    let second = w.run(&[("CI_COMMIT_SHA", "2222222")]);
    assert!(skipped(&second), "{second}");
}

#[test]
fn the_recorder_stores_names_found_irrelevant() {
    let w = Ws::new("stored");
    w.run(&[("CI_COMMIT_SHA", "1111111")]);
    assert!(!w.stored_ignored().contains(&"CI_COMMIT_SHA".to_string()));

    let enabled = Ws::new("stored-enabled");
    enabled.run(&[("CI_COMMIT_SHA", "1111111"), ("STOOP_ENABLE_CI_ENV", "1")]);
    assert!(enabled
        .stored_ignored()
        .contains(&"CI_COMMIT_SHA".to_string()));
}

#[test]
fn a_behavioural_flag_still_forces_a_rerun() {
    let w = Ws::new("flag");
    w.run(&[("NODE_ENV", "test")]);
    let second = w.run(&[("NODE_ENV", "production")]);
    assert!(!skipped(&second), "{second}");
}

#[test]
fn a_ci_name_the_command_mentions_is_omitted_by_default() {
    let w = Ws::new("mention-default");
    let script = "cat in.txt >/dev/null; echo $CI_COMMIT_SHA >/dev/null";
    let run = |sha: &str| {
        w.stoop(
            &[("CI_COMMIT_SHA", sha)],
            &["run", "--root", ".", "--key", "v", "--", "sh", "-c", script],
        )
        .1
    };
    assert!(run("first").contains("stoop: recorded "));
    let second = run("second");
    assert!(skipped(&second), "{second}");
}

#[test]
fn a_name_the_command_text_mentions_still_counts() {
    let w = Ws::new("mention");
    let script = "cat in.txt > /dev/null; echo $CI_COMMIT_SHA > /dev/null";
    let run = |sha: &str| {
        w.stoop(
            &[("CI_COMMIT_SHA", sha), ("STOOP_ENABLE_CI_ENV", "1")],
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
fn explain_names_why_a_ci_variable_counts() {
    let w = Ws::new("explain");
    fs::write(w.repo().join("in.txt"), "CI_COMMIT_SHA\n").unwrap();
    w.run(&[("CI_COMMIT_SHA", "1111111"), ("STOOP_ENABLE_CI_ENV", "1")]);
    let (_, stderr) = w.stoop(
        &[("CI_COMMIT_SHA", "2222222"), ("STOOP_ENABLE_CI_ENV", "1")],
        &[
            "explain", "--root", ".", "--key", "v", "--", "sh", "-c", SCRIPT,
        ],
    );
    assert!(
        stderr.contains("env `CI_COMMIT_SHA` changed") && stderr.contains("named in file in.txt"),
        "{stderr}"
    );
}

#[test]
fn an_unmentioned_namespace_name_can_disappear_without_a_miss() {
    let w = Ws::new("explain-marker-removed");
    let id = opaque(0);
    assert!(w.run(&[("NSC_VM_ID", &id)]).contains("stoop: recorded "));
    let (code, stderr) = w.stoop(
        &[],
        &[
            "explain", "--root", ".", "--key", "v", "--", "sh", "-c", SCRIPT,
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    assert!(skipped(&w.run(&[])));
}

#[test]
fn explaining_an_unmentioned_namespace_name_does_not_change_decisions() {
    let w = Ws::new("explain-marker-learned");
    assert!(w
        .run(&[("NSC_VM_ID", &opaque(0))])
        .contains("stoop: recorded "));
    let (code, stderr) = w.stoop(
        &[("NSC_VM_ID", &opaque(1))],
        &[
            "explain", "--root", ".", "--key", "v", "--", "sh", "-c", SCRIPT,
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    assert!(skipped(&w.run(&[("NSC_VM_ID", &opaque(2))])));
}

#[test]
fn learning_does_not_delay_skips_for_an_irrelevant_name() {
    let w = Ws::new("learn");
    for i in 0..5 {
        let stderr = w.run(&[("SESSION_MARK_LEARN", &opaque(i))]);
        if i == 0 {
            assert!(stderr.contains("stoop: recorded "), "{stderr}");
        } else {
            assert!(skipped(&stderr), "{stderr}");
        }
    }
    assert!(w.history("SESSION_MARK_LEARN")["learned"].is_number());
}

#[test]
fn learning_a_marker_gated_unnamed_name_does_not_invalidate_a_skip() {
    let w = Ws::new("marker-gated-learning");
    for i in 0..6 {
        let stderr = w.run(&[("BUILD_NUMBER", &opaque(i))]);
        if i == 0 {
            assert!(stderr.contains("stoop: recorded "), "{stderr}");
        } else {
            assert!(skipped(&stderr), "{stderr}");
        }
    }
    assert!(w.history("BUILD_NUMBER")["learned"].is_number());
}

#[test]
fn restore_mode_does_not_let_runner_learning_invalidate_a_skip() {
    let w = Ws::new("runner-learning-restore");
    for i in 0..6 {
        let stderr = w.run(&[
            ("STOOP_ENABLE_CI_ENV", "1"),
            ("STOOP_ENV_COUNT_ALL", "1"),
            ("NSC_VM_ID", &opaque(i)),
        ]);
        if i == 0 {
            assert!(stderr.contains("stoop: recorded "), "{stderr}");
        } else {
            assert!(skipped(&stderr), "{stderr}");
        }
    }
    assert!(w.history("NSC_VM_ID")["learned"].is_number());
}

#[test]
fn a_repeated_value_revokes_learning_without_invalidating_the_proof() {
    let w = Ws::new("revoke");
    for i in 0..4 {
        w.run(&[("SESSION_MARK_LEARN", &opaque(i))]);
    }
    let back = w.run(&[("SESSION_MARK_LEARN", &opaque(0))]);
    assert!(skipped(&back), "{back}");
    assert_eq!(w.history("SESSION_MARK_LEARN")["refused"], true);
    for i in 10..14 {
        let stderr = w.run(&[("SESSION_MARK_LEARN", &opaque(i))]);
        assert!(skipped(&stderr), "{stderr}");
    }
}

#[test]
fn a_repeat_on_a_skipped_run_still_blocks_learning() {
    let w = Ws::new("skip-repeat");
    let mark = |value: &str| w.run(&[("SESSION_MARK_LEARN", value)]);
    assert!(mark(&opaque(0)).contains("stoop: recorded "));
    for value in [opaque(1), opaque(0), opaque(2), opaque(3), opaque(4)] {
        assert!(skipped(&mark(&value)));
    }
    assert!(w.history("SESSION_MARK_LEARN")["learned"].is_null());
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
    assert!(skipped(&run(4)));
    assert!(w.history("SESSION_MARK_LEARN")["learned"].is_null());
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
    assert!(skipped(&fifth), "{fifth}");
    assert!(w.history("SESSION_MARK_LEARN")["learned"].is_null());
}

#[test]
fn forget_volatile_resets_what_was_learned() {
    let w = Ws::new("forget");
    for i in 0..5 {
        w.run(&[("SESSION_MARK_LEARN", &opaque(i))]);
    }
    assert!(w.history("SESSION_MARK_LEARN")["learned"].is_number());
    let (code, stderr) = w.stoop(&[], &["forget", "--volatile", "--root", ".", "v"]);
    assert_eq!(code, 0, "{stderr}");
    assert!(w.history("SESSION_MARK_LEARN")["learned"].is_null());
    let after = w.run(&[("SESSION_MARK_LEARN", &opaque(5))]);
    assert!(skipped(&after), "{after}");
}

#[test]
fn ls_still_lists_a_proof_with_irrelevant_environment_names() {
    let w = Ws::new("ls");
    w.run(&[("CI_COMMIT_SHA", "1111111"), ("STOOP_ENABLE_CI_ENV", "1")]);
    let out = support::stoop()
        .args(["ls", "--root", "."])
        .current_dir(w.repo())
        .env("STOOP_STORE", w.store())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("v"), "{stdout}");
    assert!(w.stored_ignored().contains(&"CI_COMMIT_SHA".to_string()));
}

#[test]
fn a_damaged_learner_state_warns_without_preventing_recording() {
    let w = Ws::new("damaged");
    fs::create_dir_all(w.store()).unwrap();
    fs::write(w.store().join("volatile-v1.json"), b"{not json").unwrap();
    let stderr = w.run(&[("SESSION_MARK_LEARN", &opaque(0))]);
    assert!(stderr.contains("volatile env records"), "{stderr}");
    assert!(stderr.contains("stoop: recorded "), "{stderr}");
}

#[test]
fn a_plain_value_stops_learning_but_does_not_invalidate_an_irrelevant_name() {
    let w = Ws::new("plain-after-learning");
    for i in 0..4 {
        w.run(&[("SESSION_MARK_LEARN", &opaque(i))]);
    }
    assert!(w.history("SESSION_MARK_LEARN")["learned"].is_number());
    let plain = w.run(&[("SESSION_MARK_LEARN", "production")]);
    assert!(skipped(&plain), "{plain}");
    assert!(w.history("SESSION_MARK_LEARN")["learned"].is_null());
}

#[test]
fn an_unset_irrelevant_learned_name_still_skips() {
    let w = Ws::new("unset-after-learning");
    for i in 0..4 {
        w.run(&[("SESSION_MARK_LEARN", &opaque(i))]);
    }
    let unset = w.run(&[]);
    assert!(skipped(&unset), "{unset}");
}

#[test]
fn forgetting_learning_does_not_hide_a_file_mentioned_name() {
    let w = Ws::new("forget-exclusion");
    fs::write(w.repo().join("in.txt"), "SESSION_MARK_LEARN\n").unwrap();
    for i in 0..4 {
        w.run(&[("SESSION_MARK_LEARN", &opaque(i))]);
    }
    let (code, stderr) = w.stoop(&[], &["forget", "--volatile", "--root", ".", "v"]);
    assert_eq!(code, 0, "{stderr}");
    let after = w.run(&[("SESSION_MARK_LEARN", &opaque(4))]);
    assert!(
        !skipped(&after) && after.contains("env `SESSION_MARK_LEARN` changed"),
        "{after}"
    );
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
fn an_unmentioned_build_number_skips_outside_its_provider() {
    let w = Ws::new("build-number");
    w.run(&[("BUILD_NUMBER", "101")]);
    let second = w.run(&[("BUILD_NUMBER", "102")]);
    assert!(skipped(&second), "{second}");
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
fn an_irrelevant_ci_name_that_appears_does_not_stop_a_skip() {
    let w = Ws::new("curated-appears");
    w.run(&[]);
    let appears = w.run(&[("CI_JOB_ID", "1001")]);
    assert!(skipped(&appears), "{appears}");
    let again = w.run(&[("CI_JOB_ID", "1002")]);
    assert!(skipped(&again), "{again}");
}

#[test]
fn an_irrelevant_ci_name_that_disappears_does_not_stop_a_skip() {
    let w = Ws::new("curated-disappears");
    w.run(&[("CI_JOB_ID", "1001")]);
    let gone = w.run(&[]);
    assert!(skipped(&gone), "{gone}");
    let again = w.run(&[]);
    assert!(skipped(&again), "{again}");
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
fn a_plain_value_resets_learning_and_four_fresh_values_relearn_it() {
    let w = Ws::new("relearn-after-plain");
    for i in 0..4 {
        w.run(&[("SESSION_MARK_LEARN", &opaque(i))]);
    }
    assert!(w.history("SESSION_MARK_LEARN")["learned"].is_number());
    let plain = w.run(&[("SESSION_MARK_LEARN", "production")]);
    assert!(skipped(&plain), "{plain}");
    assert!(w.history("SESSION_MARK_LEARN")["learned"].is_null());
    for i in 4..7 {
        assert!(skipped(&w.run(&[("SESSION_MARK_LEARN", &opaque(i))])));
        assert!(w.history("SESSION_MARK_LEARN")["learned"].is_null());
    }
    assert!(skipped(&w.run(&[("SESSION_MARK_LEARN", &opaque(7))])));
    assert!(w.history("SESSION_MARK_LEARN")["learned"].is_number());
}

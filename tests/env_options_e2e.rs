//! The run options also come from environment variables. Each test records a proof, then asks
//! `stoop explain` (exit 0 = would skip, 1 = would run) or runs again, so the variable is judged
//! by what it does to a real proof, with a control that must disagree whenever the variable is
//! absent or different.
#![cfg(target_os = "linux")]

mod support;

use std::fs;
use std::path::PathBuf;
use std::process::Output;
use support::ClearStoopEnv;

struct Ws {
    root: PathBuf,
    store: PathBuf,
}

impl Ws {
    fn new(name: &str) -> Ws {
        let root =
            std::env::temp_dir().join(format!("stoop-envopts-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        // Not a Git repository: in one, only tracked files count by content, and these tests
        // change files the command reads.
        fs::write(root.join("in.txt"), "one").unwrap();
        let store = root.with_extension("store");
        let _ = fs::remove_dir_all(&store);
        Ws { root, store }
    }

    fn write(&self, rel: &str, body: &str) {
        fs::write(self.root.join(rel), body).unwrap();
    }

    /// A path beside the workspace, outside the repository root.
    fn outside(&self, name: &str) -> PathBuf {
        self.root.with_extension(format!("outside-{name}"))
    }

    /// `stoop <verb> <flags> -- sh -c <script>` with `env` set on top of a cleared environment.
    fn stoop(&self, verb: &str, flags: &[&str], env: &[(&str, &str)], script: &str) -> Output {
        let mut command = support::stoop();
        command
            .arg(verb)
            .args(flags)
            .args(["--", "sh", "-c", script])
            .current_dir(&self.root)
            .clear_stoop_env()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.root)
            .env("STOOP_STORE", &self.store)
            .env("STOOP_LEARN_VOLATILE", "0")
            .env("STOOP_REPORT", "off");
        for (name, value) in env {
            command.env(name, value);
        }
        command.output().unwrap()
    }

    fn record(&self, flags: &[&str], env: &[(&str, &str)], script: &str) {
        let out = self.stoop("run", flags, env, script);
        let stderr = text(&out);
        assert!(
            out.status.success() && stderr.contains("stoop: recorded "),
            "{stderr}"
        );
    }

    /// Whether `explain` says the command would be skipped.
    fn would_skip(&self, flags: &[&str], env: &[(&str, &str)], script: &str) -> bool {
        let out = self.stoop("explain", flags, env, script);
        match out.status.code() {
            Some(0) => true,
            Some(1) => false,
            other => panic!("explain exited {other:?}: {}", text(&out)),
        }
    }
}

fn text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

const COPY: &str = "cat in.txt > out.txt";

#[test]
fn a_probe_variable_is_part_of_the_proof_exactly_like_the_flag() {
    let w = Ws::new("probe-same-as-flag");
    w.write("probe.txt", "a");
    w.record(&["--key", "p", "--probe", "cat probe.txt"], &[], COPY);
    // The same probe by variable matches the proof the flag recorded.
    assert!(w.would_skip(&["--key", "p"], &[("STOOP_PROBE", "cat probe.txt")], COPY));
    // Control: with no probe the proof does not match, so the variable is doing the work.
    assert!(!w.would_skip(&["--key", "p"], &[], COPY));
}

#[test]
fn a_changed_probe_given_by_variable_prevents_a_skip() {
    let w = Ws::new("probe-changed");
    // Outside the repository, so the command's own reads cannot notice the change: only the probe can.
    let fact = w.outside("fact.txt");
    fs::write(&fact, "a").unwrap();
    let probe = format!("cat {}", fact.display());
    let env = [("STOOP_PROBE", probe.as_str())];
    w.record(&["--key", "p"], &env, COPY);
    assert!(w.would_skip(&["--key", "p"], &env, COPY));
    fs::write(&fact, "b").unwrap();
    assert!(!w.would_skip(&["--key", "p"], &env, COPY));
    let out = w.stoop("run", &["--key", "p"], &env, COPY);
    let stderr = text(&out);
    assert!(
        stderr.contains(&format!("probe `{probe}` changed")),
        "{stderr}"
    );
}

#[test]
fn every_line_of_a_probe_variable_is_a_probe() {
    let w = Ws::new("probe-lines");
    let (a, b) = (w.outside("a.txt"), w.outside("b.txt"));
    fs::write(&a, "a").unwrap();
    fs::write(&b, "b").unwrap();
    let probes = format!("cat {}\n\ncat {}\n", a.display(), b.display());
    let env = [("STOOP_PROBE", probes.as_str())];
    w.record(&["--key", "p"], &env, COPY);
    assert!(w.would_skip(&["--key", "p"], &env, COPY));
    fs::write(&b, "changed").unwrap();
    assert!(
        !w.would_skip(&["--key", "p"], &env, COPY),
        "the second line is a probe too"
    );
}

#[test]
fn an_ignore_variable_exempts_a_read_like_the_flag() {
    let w = Ws::new("ignore");
    w.write("noise.txt", "one");
    let script = "cat in.txt noise.txt > out.txt";
    let env = [("STOOP_IGNORE", "noise.txt")];
    w.record(&["--key", "i"], &env, script);
    w.write("noise.txt", "a much longer replacement");
    assert!(
        w.would_skip(&["--key", "i"], &env, script),
        "the ignored file changed"
    );
    // The flag spells the same rule, so the proof the variable recorded still matches.
    assert!(w.would_skip(&["--key", "i", "--ignore", "noise.txt"], &[], script));
    // Control: without the rule the same change is a real input change.
    let control = Ws::new("ignore-control");
    control.write("noise.txt", "one");
    control.record(&["--key", "i"], &[], script);
    control.write("noise.txt", "a much longer replacement");
    assert!(!control.would_skip(&["--key", "i"], &[], script));
}

#[test]
fn an_env_variable_forces_a_name_to_count() {
    let w = Ws::new("env-forced");
    let script = "true";
    let env = [("STOOP_ENV", "FOO")];
    w.record(&["--key", "e"], &[env[0], ("FOO", "1")], script);
    assert!(w.would_skip(&["--key", "e"], &[env[0], ("FOO", "1")], script));
    assert!(!w.would_skip(&["--key", "e"], &[env[0], ("FOO", "2")], script));
    // Control: FOO is not named by the command, so a proof recorded without the variable never
    // counts it and a changed FOO is not a change.
    let control = Ws::new("env-forced-control");
    control.record(&["--key", "e"], &[("FOO", "1")], script);
    assert!(control.would_skip(&["--key", "e"], &[("FOO", "2")], script));
}

#[test]
fn an_ignore_env_variable_exempts_a_named_variable() {
    let w = Ws::new("ignore-env");
    let script = "echo $FOO > out.txt";
    let env = [("STOOP_IGNORE_ENV", "FOO")];
    w.record(&["--key", "x"], &[env[0], ("FOO", "1")], script);
    assert!(w.would_skip(&["--key", "x"], &[env[0], ("FOO", "2")], script));
    // Control: FOO is named in the command, so without the exemption a change is noticed.
    let control = Ws::new("ignore-env-control");
    control.record(&["--key", "x"], &[("FOO", "1")], script);
    assert!(!control.would_skip(&["--key", "x"], &[("FOO", "2")], script));
}

#[test]
fn a_max_age_variable_expires_a_proof_and_a_longer_one_keeps_it() {
    let w = Ws::new("max-age");
    w.record(&["--key", "m"], &[], COPY);
    std::thread::sleep(std::time::Duration::from_millis(2200));
    assert!(
        !w.would_skip(&["--key", "m"], &[("STOOP_MAX_AGE", "1")], COPY),
        "expired"
    );
    assert!(w.would_skip(&["--key", "m"], &[("STOOP_MAX_AGE", "1h")], COPY));
    // A flag replaces the variable.
    assert!(w.would_skip(
        &["--key", "m", "--max-age", "1h"],
        &[("STOOP_MAX_AGE", "1")],
        COPY
    ));
}

#[test]
fn a_key_variable_names_the_proof_and_a_flag_wins() {
    let w = Ws::new("key");
    w.record(&[], &[("STOOP_KEY", "named")], COPY);
    assert!(
        w.would_skip(&["--key", "named"], &[], COPY),
        "the variable named the proof"
    );
    assert!(w.would_skip(&[], &[("STOOP_KEY", "named")], COPY));
    assert!(
        !w.would_skip(&["--key", "other"], &[("STOOP_KEY", "named")], COPY),
        "the flag wins"
    );
}

#[test]
fn a_root_variable_selects_the_repository_root() {
    let w = Ws::new("root");
    w.record(&["--key", "r"], &[("STOOP_ROOT", ".")], COPY);
    assert!(w.would_skip(&["--key", "r", "--root", "."], &[], COPY));
    // A root outside this checkout is a different repository and must not match.
    fs::create_dir_all(w.root.join("sub")).unwrap();
    assert!(!w.would_skip(&["--key", "r"], &[("STOOP_ROOT", "sub")], COPY));
}

#[test]
fn switch_variables_follow_the_shared_truthiness_on_a_real_run() {
    let w = Ws::new("quiet");
    w.record(&["--key", "q"], &[], COPY);
    for on in ["1", "true", "yes"] {
        let out = w.stoop("run", &["--key", "q"], &[("STOOP_QUIET", on)], COPY);
        assert!(
            out.status.success() && text(&out).is_empty(),
            "{on}: {}",
            text(&out)
        );
    }
    for off in ["", "0", "false", "no", "off"] {
        let out = w.stoop("run", &["--key", "q"], &[("STOOP_QUIET", off)], COPY);
        assert!(
            text(&out).contains("stoop: skip"),
            "{off:?}: {}",
            text(&out)
        );
    }
}

#[test]
fn option_variables_are_never_environment_inputs() {
    let w = Ws::new("not-inputs");
    // Counting every unnamed variable is where an extra stoop variable would show up.
    let count_all = ("STOOP_ENV_COUNT_ALL", "1");
    w.record(&["--key", "n"], &[count_all], COPY);
    assert!(w.would_skip(&["--key", "n"], &[count_all], COPY));
    for (name, value) in [
        ("STOOP_LITERAL", "1"),
        ("STOOP_QUIET", "1"),
        ("STOOP_MAX_AGE", "7d"),
        ("STOOP_ROOT", "."),
    ] {
        assert!(
            w.would_skip(&["--key", "n"], &[count_all, (name, value)], COPY),
            "{name} changed the decision"
        );
    }
    // Control: the same setting does count an ordinary variable, so the check can fail.
    assert!(!w.would_skip(
        &["--key", "n"],
        &[count_all, ("UNRELATED_VARIABLE", "1")],
        COPY
    ));
}

#[test]
fn a_bad_value_is_a_usage_error_before_the_command_runs() {
    let w = Ws::new("bad-value");
    let out = w.stoop(
        "run",
        &["--key", "b"],
        &[("STOOP_MAX_AGE", "soon")],
        "echo ran > ran.txt",
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out).contains("STOOP_MAX_AGE: "), "{}", text(&out));
    assert!(
        !w.root.join("ran.txt").exists(),
        "the command must not start"
    );
}

#[test]
fn commands_that_are_not_ci_steps_ignore_the_variables() {
    let w = Ws::new("other-commands");
    let mut command = support::stoop();
    command
        .arg("ls")
        .current_dir(&w.root)
        .clear_stoop_env()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &w.root)
        .env("STOOP_STORE", &w.store)
        .env("STOOP_MAX_AGE", "soon");
    let out = command.output().unwrap();
    assert!(out.status.success(), "{}", text(&out));
}

#[test]
fn only_commands_that_read_the_file_inherit_its_environment_mentions() {
    let w = Ws::new("stat-vs-read");
    w.write(
        "notes",
        "GITHUB_EVENT_PATH GITHUB_SHA STOOP_IGNORE_ENV STOOP_RELAY_MIN_SECONDS\n",
    );
    w.write("unrelated", "GITHUB_EVENT_NAME\n");
    support::git(&w.root, &["init", "-q"]);
    support::git(&w.root, &["add", "notes", "unrelated", "in.txt"]);
    let event = w.outside("event");
    fs::write(&event, "pull_request").unwrap();
    let path = event.to_str().unwrap();
    let initial = [("GITHUB_EVENT_PATH", path), ("GITHUB_SHA", "first")];
    let changed = [
        ("GITHUB_EVENT_PATH", path),
        ("GITHUB_SHA", "second"),
        ("GITHUB_EVENT_NAME", "merge_group"),
        ("STOOP_IGNORE_ENV", "UNUSED"),
        ("STOOP_RELAY_MIN_SECONDS", "0"),
    ];
    let stat = "stat -c %s notes >/dev/null; cat in.txt";
    let read = "cat notes";
    let enabled = ["--enable-ci-env"];
    w.record(&enabled, &initial, stat);
    w.record(&enabled, &initial, read);
    fs::write(&event, "merge_group").unwrap();
    let repeat = w.stoop("run", &enabled, &changed, stat);
    assert!(
        repeat.status.success() && text(&repeat).contains("stoop: skip "),
        "{}",
        text(&repeat)
    );
    assert_eq!(repeat.stdout, b"one");
    assert!(
        !w.would_skip(&enabled, &initial, read),
        "referenced event changed"
    );
    fs::write(&event, "pull_request").unwrap();
    assert!(w.would_skip(&enabled, &initial, read));
    assert!(!w.would_skip(&enabled, &changed, read));
    assert!(!w.would_skip(&["--enable-ci-env", "--env", "GITHUB_SHA"], &changed, stat));
    w.write("notes", "different size");
    assert!(!w.would_skip(&enabled, &initial, stat), "dirty worktree");
    support::git(&w.root, &["add", "notes"]);
    assert!(w.would_skip(&enabled, &initial, stat), "only metadata");
    assert!(!w.would_skip(&enabled, &initial, read), "consumed bytes");
    fs::remove_file(event).unwrap();
}

#[test]
fn ci_and_stoop_mentions_require_opt_in_on_real_proofs() {
    let w = Ws::new("ci-env-policy");
    w.write(
        "notes",
        "CI GITHUB_SHA GITHUB_WORKFLOW_SHA GITHUB_EVENT_PATH CI_COMMIT_SHA CIRCLE_BUILD_NUM BUILDKITE_BUILD_ID BUILD_NUMBER JENKINS_URL STOOP_FUTURE_CONTROL APP_SETTING\n",
    );
    support::git(&w.root, &["init", "-q"]);
    support::git(&w.root, &["add", "notes", "in.txt"]);
    let event = w.outside("ci-policy-event");
    fs::write(&event, "first event").unwrap();
    let path = event.to_str().unwrap();
    let initial = [
        ("CI", "true"),
        ("GITHUB_SHA", "first"),
        ("GITHUB_WORKFLOW_SHA", "workflow-first"),
        ("GITHUB_EVENT_PATH", path),
        ("CI_COMMIT_SHA", "gitlab-first"),
        ("GITHUB_RUN_NUMBER", "1"),
        ("CIRCLE_BUILD_NUM", "101"),
        ("BUILDKITE_BUILD_ID", "build-first"),
        ("BUILD_NUMBER", "201"),
        ("JENKINS_URL", "https://jenkins.example/"),
        ("STOOP_FUTURE_CONTROL", "first"),
        ("APP_SETTING", "same"),
    ];
    let mut changed = initial;
    for (name, value) in &mut changed {
        match *name {
            "CI" => *value = "other",
            "GITHUB_SHA" => *value = "second",
            "GITHUB_WORKFLOW_SHA" => *value = "workflow-second",
            "CI_COMMIT_SHA" => *value = "gitlab-second",
            "CIRCLE_BUILD_NUM" => *value = "102",
            "BUILDKITE_BUILD_ID" => *value = "build-second",
            "BUILD_NUMBER" => *value = "202",
            "STOOP_FUTURE_CONTROL" => *value = "second",
            _ => {}
        }
    }
    let script = "cat notes >/dev/null; printf '%s' \"$GITHUB_SHA\" >/dev/null";
    let key = ["--key", "policy"];
    w.record(&key, &initial, script);
    let proof: serde_json::Value =
        serde_json::from_slice(&fs::read(w.store.join("proofs/policy.json")).unwrap()).unwrap();
    let record = &proof["proofs"][0];
    for name in [
        "CI",
        "GITHUB_SHA",
        "GITHUB_WORKFLOW_SHA",
        "GITHUB_EVENT_PATH",
        "CI_COMMIT_SHA",
        "CIRCLE_BUILD_NUM",
        "BUILDKITE_BUILD_ID",
        "BUILD_NUMBER",
        "STOOP_FUTURE_CONTROL",
    ] {
        assert!(record["env"].get(name).is_none(), "{name}: {record}");
        assert!(
            record["env_relevance"]["reasons"].get(name).is_none(),
            "{name}: {record}"
        );
        assert!(
            !record["env_relevance"]["ignored"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == name),
            "{name}: {record}"
        );
    }
    assert!(!record["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v["path"] == path));
    fs::write(&event, "second event").unwrap();
    let repeat = w.stoop("run", &key, &changed, script);
    assert!(
        repeat.status.success() && text(&repeat).contains("stoop: skip"),
        "{}",
        text(&repeat)
    );

    // The same key must not reuse the default proof when relevance is enabled.
    let enabled = ["--key", "policy", "--enable-ci-env"];
    let switched = w.stoop("run", &enabled, &changed, script);
    assert!(
        switched.status.success() && !text(&switched).contains("stoop: skip"),
        "{}",
        text(&switched)
    );
    let mut enabled_env = changed.to_vec();
    enabled_env.push(("STOOP_ENABLE_CI_ENV", "1"));
    assert!(w.would_skip(&key, &enabled_env, script));
    enabled_env
        .iter_mut()
        .find(|(name, _)| *name == "GITHUB_RUN_NUMBER")
        .unwrap()
        .1 = "2";
    assert!(w.would_skip(&key, &enabled_env, script));
    enabled_env
        .iter_mut()
        .find(|(name, _)| *name == "GITHUB_SHA")
        .unwrap()
        .1 = "third";
    assert!(!w.would_skip(&key, &enabled_env, script));
    let rerun = w.stoop("run", &key, &enabled_env, script);
    assert!(
        rerun.status.success() && !text(&rerun).contains("stoop: skip"),
        "{}",
        text(&rerun)
    );

    let ordinary = ["--key", "ordinary"];
    w.record(&ordinary, &initial, script);
    let mut app_changed = initial;
    app_changed
        .iter_mut()
        .find(|(name, _)| *name == "APP_SETTING")
        .unwrap()
        .1 = "different";
    assert!(!w.would_skip(&ordinary, &app_changed, script));
    w.write("notes", "changed file");
    assert!(!w.would_skip(&ordinary, &initial, script));
    fs::remove_file(event).unwrap();
}

#[test]
fn enabling_ci_relevance_also_counts_mentioned_stoop_controls() {
    let w = Ws::new("stoop-control-policy");
    let script = "printf '%s' \"$STOOP_FUTURE_CONTROL\" >/dev/null; cat in.txt >/dev/null";
    let key = ["--key", "control"];
    w.record(&key, &[("STOOP_FUTURE_CONTROL", "first")], script);
    let default = w.stoop("run", &key, &[("STOOP_FUTURE_CONTROL", "second")], script);
    assert!(
        default.status.success() && text(&default).contains("stoop: skip"),
        "{}",
        text(&default)
    );

    let enabled = ["--key", "control", "--enable-ci-env"];
    let switched = w.stoop(
        "run",
        &enabled,
        &[("STOOP_FUTURE_CONTROL", "second")],
        script,
    );
    assert!(
        switched.status.success() && !text(&switched).contains("stoop: skip"),
        "{}",
        text(&switched)
    );
    let env = [
        ("STOOP_ENABLE_CI_ENV", "1"),
        ("STOOP_FUTURE_CONTROL", "third"),
    ];
    let changed = w.stoop("run", &key, &env, script);
    assert!(
        changed.status.success() && !text(&changed).contains("stoop: skip"),
        "{}",
        text(&changed)
    );
}

#[test]
fn a_runner_hostname_change_skips_but_a_workflow_edit_runs() {
    let w = Ws::new("ci-runner-hostname");
    fs::create_dir_all(w.root.join(".github/workflows")).unwrap();
    let path = ".github/workflows/ci.yml";
    w.write(path, "name: checks\n# HOSTNAME\n");
    let script = "cat .github/workflows/ci.yml";
    let first = [("GITHUB_ACTIONS", "true"), ("HOSTNAME", "runner-a")];
    let next = [("GITHUB_ACTIONS", "true"), ("HOSTNAME", "runner-b")];
    w.record(&[], &first, script);
    let repeat = w.stoop("run", &[], &next, script);
    assert!(repeat.status.success() && text(&repeat).contains("stoop: skip "));
    assert_eq!(repeat.stdout, b"name: checks\n# HOSTNAME\n");

    w.write(path, "name: updated checks\n# HOSTNAME\n");
    let changed = w.stoop("run", &[], &next, script);
    let log = text(&changed);
    assert!(changed.status.success(), "{log}");
    assert!(
        log.contains("input .github/workflows/ci.yml changed"),
        "{log}"
    );
    assert!(!log.contains("env `HOSTNAME` changed"), "{log}");
    assert_eq!(changed.stdout, b"name: updated checks\n# HOSTNAME\n");
}

#[test]
fn a_command_can_require_its_runner_hostname() {
    let w = Ws::new("ci-hostname-opt-in");
    let first = [("CI", "true"), ("HOSTNAME", "runner-a")];
    let next = [("CI", "true"), ("HOSTNAME", "runner-b")];
    let script = "printf '%s\\n' \"$HOSTNAME\"; cat in.txt";
    for flags in [
        ["--key", "forced", "--env", "HOSTNAME"].as_slice(),
        &["--key", "enabled", "--enable-ci-env"],
    ] {
        w.record(flags, &first, script);
        assert!(w.would_skip(flags, &first, script));
        let changed = w.stoop("run", flags, &next, script);
        assert!(changed.status.success());
        assert!(text(&changed).contains("env `HOSTNAME` changed"));
        assert_eq!(changed.stdout, b"runner-b\none");
    }
}

#[test]
fn generic_build_number_is_ordinary_without_a_provider_marker() {
    let w = Ws::new("generic-build-number");
    let script = "printf '%s' \"$BUILD_NUMBER\" >/dev/null; cat in.txt >/dev/null";
    let flags = ["--key", "generic"];
    w.record(&flags, &[("BUILD_NUMBER", "first")], script);
    assert!(!w.would_skip(&flags, &[("BUILD_NUMBER", "second")], script));
}

#[test]
fn shell_step_accepts_both_ci_relevance_switches() {
    let w = Ws::new("shell-ci-policy");
    w.write(
        "step.sh",
        "printf '%s' \"$GITHUB_SHA\" >/dev/null; cat in.txt >/dev/null\n",
    );
    support::git(&w.root, &["init", "-q"]);
    support::git(&w.root, &["add", "step.sh", "in.txt"]);
    let invoke = |sha: &str, flag: bool, env_switch: bool| {
        let mut cmd = support::stoop();
        cmd.current_dir(&w.root)
            .clear_stoop_env()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &w.root)
            .env("STOOP_STORE", &w.store)
            .env("STOOP_LEARN_VOLATILE", "0")
            .env("GITHUB_SHA", sha)
            .arg("sh");
        if flag {
            cmd.arg("--enable-ci-env");
        }
        if env_switch {
            cmd.env("STOOP_ENABLE_CI_ENV", "1");
        }
        cmd.arg("step.sh").output().unwrap()
    };
    let first = invoke("first", true, false);
    assert!(
        first.status.success() && text(&first).contains("stoop: recorded "),
        "{}",
        text(&first)
    );
    let same = invoke("first", false, true);
    assert!(
        same.status.success() && text(&same).contains("stoop: skip"),
        "{}",
        text(&same)
    );
    let changed = invoke("second", false, true);
    assert!(
        changed.status.success() && !text(&changed).contains("stoop: skip"),
        "{}",
        text(&changed)
    );
}

#[test]
fn explicit_ci_names_include_their_value_and_event_payload() {
    let w = Ws::new("force-ci-names");
    let event = w.outside("forced-event");
    fs::write(&event, "first").unwrap();
    let path = event.to_str().unwrap();
    let script = "cat in.txt >/dev/null";
    let initial = [("GITHUB_SHA", "first"), ("GITHUB_EVENT_PATH", path)];
    let changed_sha = [("GITHUB_SHA", "second"), ("GITHUB_EVENT_PATH", path)];
    let sha = ["--key", "sha", "--env", "GITHUB_SHA"];
    w.record(&sha, &initial, script);
    assert!(!w.would_skip(&sha, &changed_sha, script));
    let event_flags = ["--key", "event", "--env", "GITHUB_EVENT_PATH"];
    w.record(&event_flags, &initial, script);
    fs::write(&event, "second").unwrap();
    assert!(!w.would_skip(&event_flags, &initial, script));
    fs::remove_file(event).unwrap();
}

#[test]
fn a_full_environment_dump_does_not_record_ci_or_stoop_names_by_default() {
    let w = Ws::new("dump-ci-policy");
    let script = "printenv >/dev/null; cat in.txt >/dev/null";
    let initial = [
        ("CI", "true"),
        ("GITHUB_SHA", "first"),
        ("HOSTNAME", "runner-a"),
        ("STOOP_FUTURE_CONTROL", "first"),
    ];
    let changed = [
        ("CI", "other"),
        ("GITHUB_SHA", "second"),
        ("HOSTNAME", "runner-b"),
        ("STOOP_FUTURE_CONTROL", "second"),
    ];
    w.record(&["--key", "dump"], &initial, script);
    let repeat = w.stoop("run", &["--key", "dump"], &changed, script);
    assert!(
        repeat.status.success() && text(&repeat).contains("stoop: skip"),
        "{}",
        text(&repeat)
    );
    assert!(!w.would_skip(&["--key", "dump"], &[("APP_SETTING", "new")], script));
}

#[test]
fn an_unmentioned_control_added_after_a_full_environment_scan_is_not_a_dependency() {
    let w = Ws::new("retired-controls");
    let script = "printenv > /dev/null; cat in.txt";
    w.record(&[], &[], script);
    for name in [
        "STOOP_RELAY_MIN_SECONDS",
        "STOOP_FUTURE_CONTROL",
        "GITHUB_SHA",
    ] {
        assert!(w.would_skip(&[], &[(name, "1")], script), "{name}");
    }
    assert!(!w.would_skip(&[], &[("REAL_SETTING", "1")], script));
}

const WORKFLOW: &str = "run: echo $APP_BUILD_ID\n";

#[test]
fn files_matching_an_env_mention_ignore_pattern_are_not_read_for_names() {
    let w = Ws::new("mention-ignore");
    w.write("wf.yml", WORKFLOW);
    let script = "cat wf.yml > out.txt";
    let flags = ["--key", "m", "--env-mention-ignore", "wf.yml"];
    w.record(&flags, &[("APP_BUILD_ID", "1")], script);
    assert!(w.would_skip(&flags, &[("APP_BUILD_ID", "2")], script));
    // Control: without the pattern the file names the variable, so a change is noticed.
    let control = Ws::new("mention-ignore-control");
    control.write("wf.yml", WORKFLOW);
    control.record(&["--key", "m"], &[("APP_BUILD_ID", "1")], script);
    assert!(!control.would_skip(&["--key", "m"], &[("APP_BUILD_ID", "2")], script));
    // An ignored file is still an input: changing it runs the command again.
    w.write("wf.yml", "run: echo changed\n");
    assert!(!w.would_skip(&flags, &[("APP_BUILD_ID", "1")], script));
}

#[test]
fn a_proof_recorded_with_a_mention_ignore_set_is_not_reused_with_another() {
    let w = Ws::new("mention-ignore-set");
    w.write("wf.yml", WORKFLOW);
    let script = "cat wf.yml > out.txt";
    let env = [("APP_BUILD_ID", "1")];
    let flags = ["--key", "s", "--env-mention-ignore", "wf.yml"];
    w.record(&flags, &env, script);
    assert!(w.would_skip(&flags, &env, script));
    // The files and the environment are unchanged; only the pattern set differs.
    assert!(!w.would_skip(&["--key", "s"], &env, script));
    assert!(!w.would_skip(
        &["--key", "s", "--env-mention-ignore", "other"],
        &env,
        script
    ));
    let out = w.stoop("explain", &["--key", "s"], &env, script);
    assert!(text(&out).contains("env mention ignore"), "{}", text(&out));
}

#[test]
fn an_env_mention_ignore_variable_is_the_same_as_its_flag() {
    let w = Ws::new("mention-ignore-variable");
    w.write("wf.yml", WORKFLOW);
    let script = "cat wf.yml > out.txt";
    w.record(
        &["--key", "v", "--env-mention-ignore", "wf.yml"],
        &[("APP_BUILD_ID", "1")],
        script,
    );
    let env = [
        ("STOOP_ENV_MENTION_IGNORE", "wf.yml"),
        ("APP_BUILD_ID", "2"),
    ];
    assert!(w.would_skip(&["--key", "v"], &env, script));
}

#[test]
fn a_module_that_only_exports_is_not_an_environment_dump() {
    let w = Ws::new("esm-export");
    w.write("mod.mjs", "export default 1;\nexport const mode = 'x';\n");
    let script = "cat mod.mjs > out.txt";
    w.record(&["--key", "e"], &[("UNRELATED_VAR", "1")], script);
    assert!(w.would_skip(&["--key", "e"], &[("UNRELATED_VAR", "2")], script));
    // Control: a file that dumps the environment counts every variable.
    let control = Ws::new("esm-export-control");
    control.write("mod.mjs", "export -p\n");
    control.record(&["--key", "e"], &[("UNRELATED_VAR", "1")], script);
    assert!(!control.would_skip(&["--key", "e"], &[("UNRELATED_VAR", "2")], script));
}

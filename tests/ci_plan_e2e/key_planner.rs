//! Real recorded Linux proofs, with a pass-service fixture and no Actions API.
use super::*;

/// One job of a wired workflow: extra job keys, and steps around the command.
#[derive(Default)]
struct Job<'a> {
    id: &'a str,
    keys: &'a str,
    before: &'a str,
    command_keys: &'a str,
    after: &'a str,
}

struct Wired {
    dir: Scratch,
    root: std::path::PathBuf,
    socket: std::path::PathBuf,
    state: std::sync::Arc<std::sync::Mutex<ManagedFixture>>,
    worker: Option<std::thread::JoinHandle<()>>,
}

const RUNNER: &str = if cfg!(target_arch = "aarch64") {
    "ubuntu-24.04-arm"
} else {
    "ubuntu-24.04"
};

impl Wired {
    fn new(name: &str) -> Self {
        let dir =
            Scratch(std::env::temp_dir().join(format!("stoop-gap-{name}-{}", std::process::id())));
        let root = dir.0.join("checkout");
        fs::create_dir_all(root.join(".github/workflows")).unwrap();
        fs::create_dir_all(root.join("sub")).unwrap();
        let input = "test:\n\t@printf 'checked\\n'\n";
        fs::write(root.join("input"), input).unwrap();
        fs::write(root.join("sub/input"), input).unwrap();
        fs::write(root.join("setup.sh"), "echo setup\n").unwrap();
        fs::write(dir.0.join("event"), "{}").unwrap();
        let socket = dir.0.join("managed.sock");
        let (state, worker) = managed_relay(&socket);
        let wired = Self {
            dir,
            root,
            socket,
            state,
            worker: Some(worker),
        };
        wired.git(&["init", "-q"]);
        wired.git(&[
            "remote",
            "add",
            "origin",
            "https://github.com/example/project",
        ]);
        wired
    }

    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(&self.root)
            .env_clear()
            .env("HOME", &self.dir.0)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["-c", "core.hooksPath=/dev/null", "-c", "user.name=test"])
            .args(["-c", "user.email=test@example.invalid"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn workflow(&self, run: &str, jobs: &[Job<'_>]) -> String {
        let flags: String = jobs
            .iter()
            .map(|job| format!(" --neutral-setup {}", job.id))
            .collect();
        let checkout = "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n";
        let mut text = format!("name: Check\non: push\njobs:\n  stoop-plan:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n    outputs:\n      skip: ${{{{ steps.plan.outputs.skip }}}}\n    steps:\n{checkout}        with:\n          persist-credentials: false\n          fetch-depth: 0\n      - uses: jwaldrip/stoop@v0\n        with:\n          scope: stoop-plan\n      - id: plan\n        shell: bash\n        run: stoop plan --ci --format github{flags} --setup-input setup.sh\n");
        for Job {
            id,
            keys,
            before,
            command_keys,
            after,
        } in jobs
        {
            text.push_str(&format!("  {id}:\n    needs: [stoop-plan]\n    if: ${{{{ !cancelled() && (needs.stoop-plan.result != 'success' || !contains(needs.stoop-plan.outputs.skip, ',{id},')) }}}}\n    runs-on: {RUNNER}\n{keys}    steps:\n{checkout}      - uses: jwaldrip/stoop@v0\n        with:\n          scope: {id}\n{before}      - name: Check input\n        run: {run}\n        shell: stoop sh {{0}}\n{command_keys}{after}"));
        }
        fs::write(self.root.join(".github/workflows/check.yml"), text).unwrap();
        self.git(&["add", "."]);
        self.git(&["commit", "-qm", "workflow", "--allow-empty"]);
        self.git(&["rev-parse", "HEAD"])
    }

    fn stoop(&self, sha: &str, job: &str, run: &str) -> Command {
        let mut c = support::stoop();
        c.clear_stoop_env()
            .current_dir(&self.root)
            .env("HOME", &self.dir.0)
            .env("STOOP_LEARN_VOLATILE", "0")
            .env("STOOP_REPORT", "off")
            .env("STOOP_PASS_SEALED", "1")
            .env("STOOP_PASS_MODE", "on")
            .env("STOOP_PASS", &self.socket)
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env("GITHUB_WORKSPACE", &self.root)
            .env("GITHUB_ACTIONS", "true")
            .env("GITHUB_REPOSITORY", "example/project")
            .env("GITHUB_EVENT_NAME", "push")
            .env("GITHUB_REF_NAME", "main")
            .env("GITHUB_EVENT_PATH", self.dir.0.join("event"))
            .env("GITHUB_SERVER_URL", "https://github.com")
            .env(
                "GITHUB_WORKFLOW_REF",
                "example/project/.github/workflows/check.yml@refs/heads/main",
            )
            .env("GITHUB_SHA", sha)
            .env("GITHUB_WORKFLOW_SHA", sha)
            .env("GITHUB_JOB", job)
            .env("GITHUB_RUN_ID", run)
            .env("GITHUB_RUN_ATTEMPT", "1");
        c
    }

    /// Run the command as `job` does, from `directory`, and witness it.
    fn record(&self, sha: &str, job: &str, directory: &str, script: &str, env: &[(&str, &str)]) {
        let file = self.dir.0.join("script");
        fs::write(&file, script).unwrap();
        // A fresh store, so the command runs and publishes for this workflow.
        let out = self
            .stoop(sha, job, "10")
            .current_dir(self.root.join(directory))
            .env("STOOP_STORE", self.dir.0.join(format!("store-{sha}")))
            .envs(env.iter().copied())
            .arg("sh")
            .arg(&file)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let mut state = self.state.lock().unwrap();
        assert!(!state.envelopes.is_empty(), "no recorded proof");
        state.key_witness = Some(json!({"run_id":"10","run_attempt":1,"sha":sha,"job_id":"20"}));
    }

    /// Whether the planner refuses the workflow outright.
    fn plan_refusal(&self, sha: &str, jobs: &[&str]) -> String {
        let mut command = self.stoop(sha, "stoop-plan", "99");
        command
            .env("STOOP_STORE", self.dir.0.join("plan-store"))
            .env("GITHUB_OUTPUT", self.dir.0.join("output"))
            .env("GITHUB_STEP_SUMMARY", self.dir.0.join("summary"))
            .args(["plan", "--ci", "--format", "github"]);
        for job in jobs {
            command.args(["--neutral-setup", job]);
        }
        let result = command
            .args(["--setup-input", "setup.sh"])
            .output()
            .unwrap();
        assert!(!result.status.success(), "planner accepted the workflow");
        String::from_utf8_lossy(&result.stderr).into_owned()
    }

    /// The jobs a plan omits, as its `skip` output.
    fn plan(&self, sha: &str, jobs: &[&str], env: &[(&str, &str)]) -> String {
        let out = self.dir.0.join("output");
        fs::write(&out, "").unwrap();
        let scenario = self.state.lock().unwrap().scenario.clone();
        self.state.lock().unwrap().begin_plan(&scenario);
        let mut command = self.stoop(sha, "stoop-plan", "99");
        command
            .env("STOOP_STORE", self.dir.0.join("plan-store"))
            .env("GITHUB_OUTPUT", &out)
            .env("GITHUB_STEP_SUMMARY", self.dir.0.join("summary"))
            .envs(env.iter().copied())
            .args(["plan", "--ci", "--format", "github"]);
        for job in jobs {
            command.args(["--neutral-setup", job]);
        }
        let result = command
            .args(["--setup-input", "setup.sh"])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let output = fs::read_to_string(out).unwrap();
        let report = output
            .lines()
            .find_map(|l| l.strip_prefix("report="))
            .expect("report output");
        serde_json::from_str::<Value>(report).unwrap()["skip"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

impl Drop for Wired {
    fn drop(&mut self) {
        let _ = UnixStream::connect(&self.socket);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

const RUN: &str = "make test -rR -f input";

fn test_job() -> Job<'static> {
    Job {
        id: "test",
        ..Job::default()
    }
}

/// The planner looks passes up by command key and one environment, which is
/// only sound while no two legs can share a key.
#[test]
fn two_legs_cannot_share_a_command_key() {
    let wired = Wired::new("shared-key");
    let other = Job {
        id: "zz",
        keys: "    env:\n      MODE: other\n",
        ..Job::default()
    };
    let sha = wired.workflow(RUN, &[test_job(), other]);
    let refusal = wired.plan_refusal(&sha, &["test", "zz"]);
    assert!(refusal.contains("duplicate command key"), "{refusal}");
}

#[test]
fn setup_that_exports_run_context_keeps_the_runner() {
    let wired = Wired::new("exports");
    let sha = wired.workflow(
        RUN,
        &[Job {
            before: "      - shell: bash\n        run: echo \"MODE=$GITHUB_EVENT_NAME\" >> \"$GITHUB_ENV\"\n",
            ..test_job()
        }],
    );
    wired.record(&sha, "test", "", RUN, &[("MODE", "push")]);
    assert_eq!(wired.plan(&sha, &["test"], &[]), ",");

    let sha = wired.workflow(
        RUN,
        &[Job {
            before:
                "      - shell: bash\n        run: echo \"$RUNNER_TEMP/bin\" >> \"$GITHUB_PATH\"\n",
            ..test_job()
        }],
    );
    wired.record(&sha, "test", "", RUN, &[]);
    assert_eq!(wired.plan(&sha, &["test"], &[]), ",test,");
}

#[test]
fn a_declared_value_must_equal_the_recorded_one() {
    let wired = Wired::new("declared");
    let run = "test -n \"$MODE\" && make test -rR -f input";
    let job = || Job {
        keys: "    env:\n      MODE: declared\n",
        ..test_job()
    };
    let sha = wired.workflow(run, &[job()]);
    wired.record(&sha, "test", "", run, &[("MODE", "declared")]);
    assert_eq!(wired.plan(&sha, &["test"], &[]), ",test,");
    // The pass was recorded under a value something else supplied.
    let sha = wired.workflow(run, &[job()]);
    wired.record(&sha, "test", "", run, &[("MODE", "supplied")]);
    assert_eq!(wired.plan(&sha, &["test"], &[]), ",");
}

#[test]
fn a_later_step_that_can_fail_the_job_keeps_the_runner() {
    let wired = Wired::new("trailing");
    let failing = "      - shell: bash\n        run: exit 1\n        if: always()\n";
    let sha = wired.workflow(
        RUN,
        &[Job {
            after: failing,
            ..test_job()
        }],
    );
    wired.record(&sha, "test", "", RUN, &[]);
    assert_eq!(wired.plan(&sha, &["test"], &[]), ",");

    let tolerated = format!("{failing}        continue-on-error: true\n");
    let sha = wired.workflow(
        RUN,
        &[Job {
            after: &tolerated,
            ..test_job()
        }],
    );
    wired.record(&sha, "test", "", RUN, &[]);
    assert_eq!(wired.plan(&sha, &["test"], &[]), ",test,");

    // `|| true` cannot fail the job, unless the command can end the shell first.
    for (run, skip) in [
        ("node report.mjs emit || true", ",test,"),
        ("exit 1 || true", ","),
        ("node report.mjs $ARGS || true", ","),
        ("node report.mjs && exit 1 || true", ","),
    ] {
        let after = format!("      - shell: bash\n        run: {run}\n        if: always()\n");
        let sha = wired.workflow(
            RUN,
            &[Job {
                after: &after,
                ..test_job()
            }],
        );
        wired.record(&sha, "test", "", RUN, &[]);
        assert_eq!(wired.plan(&sha, &["test"], &[]), skip, "{run}");
    }
}

#[test]
fn a_tightened_timeout_keeps_the_runner() {
    let wired = Wired::new("timeout");
    let job = |minutes| Job {
        keys: minutes,
        ..test_job()
    };
    let sha = wired.workflow(RUN, &[job("    timeout-minutes: 30\n")]);
    wired.record(&sha, "test", "", RUN, &[]);
    assert_eq!(wired.plan(&sha, &["test"], &[]), ",test,");
    let sha = wired.workflow(RUN, &[job("    timeout-minutes: 1\n")]);
    assert_eq!(wired.plan(&sha, &["test"], &[]), ",");
}

#[test]
fn a_command_in_a_working_directory_is_witnessed() {
    let wired = Wired::new("directory");
    let sha = wired.workflow(
        RUN,
        &[Job {
            command_keys: "        working-directory: sub\n",
            ..test_job()
        }],
    );
    wired.record(&sha, "test", "sub", RUN, &[]);
    assert_eq!(wired.plan(&sha, &["test"], &[]), ",test,");
}

#[test]
fn an_early_failure_contests_the_pass_it_refutes() {
    let wired = Wired::new("early-failure");
    let run = "test \"${EARLY:-0}\" != 1 && make test -rR -f input";
    let sha = wired.workflow(run, &[test_job()]);
    wired.record(&sha, "test", "", run, &[]);
    let recorded = wired
        .state
        .lock()
        .unwrap()
        .envelopes
        .values()
        .next()
        .unwrap()
        .clone();
    // It fails before reading `input`, so its own trace shares no path list.
    let failed = wired
        .stoop(&sha, "test", "12")
        .env("STOOP_STORE", wired.dir.0.join("failed-store"))
        .env("EARLY", "1")
        .arg("sh")
        .arg(wired.dir.0.join("script"))
        .output()
        .unwrap();
    assert!(!failed.status.success(), "failure control succeeded");
    let state = wired.state.lock().unwrap();
    assert!(
        state.contested(&recorded["key"], &recorded["signature"]),
        "{:?}",
        state.key_contests
    );
}

#[test]
fn a_newer_unusable_pass_does_not_hide_an_older_one() {
    let wired = Wired::new("variant");
    let sha = wired.workflow(RUN, &[test_job()]);
    wired.record(&sha, "test", "", RUN, &[]);
    wired.state.lock().unwrap().scenario = "key-plan-variant".into();
    assert_eq!(wired.plan(&sha, &["test"], &[]), ",test,");
}

#[test]
fn witness_and_environment_gate_runner_omission() {
    let dir = Scratch(std::env::temp_dir().join(format!("stoop-key-plan-{}", std::process::id())));
    let root = dir.0.join("checkout");
    fs::create_dir_all(root.join(".github/workflows")).unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&root)
            .env_clear()
            .env("HOME", &dir.0)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.invalid",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-q"]);
    git(&[
        "remote",
        "add",
        "origin",
        "https://github.com/example/project",
    ]);
    let workflow = ".github/workflows/check.yml";
    let runner = if cfg!(target_arch = "aarch64") {
        "ubuntu-24.04-arm"
    } else {
        "ubuntu-24.04"
    };
    let text = format!("name: Check\non: push\njobs:\n  test:\n    runs-on: {runner}\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - name: Check input\n        run: make test -rR -f input\n");
    fs::write(root.join(workflow), &text).unwrap();
    fs::write(
        root.join("input"),
        "test:\n\t@if [ \"$$TEST_FAIL\" = 1 ]; then exit 1; fi; printf 'checked\\n'\n",
    )
    .unwrap();
    fs::write(root.join("setup.sh"), "echo initial setup\n").unwrap();
    fs::write(dir.0.join("script"), "make test -rR -f input").unwrap();
    fs::write(dir.0.join("event"), "{}").unwrap();
    let gh = dir.0.join("gh");
    fs::write(
        &gh,
        "#!/bin/sh\necho called >> \"$HOME/gh-calls\"\nexit 99\n",
    )
    .unwrap();
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o700)).unwrap();
    let stoop = || {
        let mut c = support::stoop();
        c.clear_stoop_env()
            .current_dir(&root)
            .env("HOME", &dir.0)
            .env("STOOP_STORE", dir.0.join("store"))
            .env("STOOP_LEARN_VOLATILE", "0")
            .env("STOOP_REPORT", "off")
            .env("TEST_FAIL", "0")
            .env("PATH", format!("{}:/usr/bin:/bin", dir.0.display()))
            .env("GITHUB_WORKSPACE", &root)
            .env("GITHUB_ACTIONS", "true")
            .env("GITHUB_REPOSITORY", "example/project")
            .env("GITHUB_EVENT_NAME", "push")
            .env("GITHUB_EVENT_PATH", dir.0.join("event"))
            .env("GITHUB_SERVER_URL", "https://github.com")
            .env(
                "GITHUB_WORKFLOW_REF",
                format!("example/project/{workflow}@refs/heads/main"),
            );
        c
    };
    let setup = stoop()
        .args([
            "ci",
            "setup",
            "--write",
            "--format",
            "json",
            "--action-ref",
            "v0",
        ])
        .output()
        .unwrap();
    assert!(
        setup.status.success(),
        "{}",
        String::from_utf8_lossy(&setup.stderr)
    );
    let generated = fs::read_to_string(root.join(workflow)).unwrap();
    let generated = generated.replace(
        "stoop plan --ci --format github",
        "stoop plan --ci --format github --neutral-setup test --setup-input setup.sh",
    );
    fs::write(root.join(workflow), generated).unwrap();
    let commit = |message: &str| {
        git(&["add", "."]);
        git(&["commit", "-qm", message]);
        git(&["rev-parse", "HEAD"])
    };
    let first = commit("initial");
    let socket = dir.0.join("managed.sock");
    let (state, worker) = managed_relay(&socket);
    let record = stoop()
        .env("STOOP_PASS_SEALED", "1")
        .env("STOOP_PASS_MODE", "on")
        .env("STOOP_PASS", &socket)
        .env("GITHUB_JOB", "test")
        .env("GITHUB_RUN_ID", "10")
        .env("GITHUB_RUN_ATTEMPT", "1")
        .env("GITHUB_SHA", &first)
        .env("GITHUB_WORKFLOW_SHA", &first)
        .arg("sh")
        .arg(dir.0.join("script"))
        .output()
        .unwrap();
    assert!(
        record.status.success(),
        "{}",
        String::from_utf8_lossy(&record.stderr)
    );
    assert_eq!(record.stdout, b"checked\n");
    {
        let mut service = state.lock().unwrap();
        assert!(!service.envelopes.is_empty(), "no recorded proof");
        assert!(
            !service.key_environments.is_empty(),
            "recording did not publish an environment"
        );
        service.key_witness =
            Some(json!({"run_id":"10","run_attempt":1,"sha":first,"job_id":"20"}));
    }
    let plan = |scenario: &str, sha: &str| {
        {
            let mut service = state.lock().unwrap();
            service.begin_plan(scenario);
            service.key_queries.clear();
        }
        let out = dir.0.join("output");
        fs::write(&out, "").unwrap();
        let result = stoop()
            .env("STOOP_PASS_SEALED", "1")
            .env("STOOP_PASS_MODE", "on")
            .env("STOOP_PASS", &socket)
            .env("GITHUB_JOB", "stoop-plan")
            .env("GITHUB_RUN_ID", "99")
            .env("GITHUB_RUN_ATTEMPT", "1")
            .env("GITHUB_SHA", sha)
            .env("GITHUB_WORKFLOW_SHA", sha)
            .env("GITHUB_OUTPUT", &out)
            .env("GITHUB_STEP_SUMMARY", dir.0.join("summary"))
            .args([
                "plan",
                "--ci",
                "--format",
                "github",
                "--neutral-setup",
                "test",
                "--setup-input",
                "setup.sh",
            ])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(!dir.0.join("gh-calls").exists(), "planner invoked gh");
        let output = fs::read_to_string(out).unwrap();
        let report = output
            .lines()
            .find_map(|l| l.strip_prefix("report="))
            .expect("report output");
        serde_json::from_str::<Value>(report).unwrap()
    };
    let skipped = |report: Value| assert_eq!(report["skip"], ",test,", "{report}");
    let kept = |report: Value| assert_ne!(report["skip"], ",test,", "{report}");
    let first_report = plan("key-plan", &first);
    skipped(first_report.clone());
    let needs = dir.0.join("needs.json");
    fs::write(&needs, serde_json::to_vec(&json!({
        "stoop-plan": {"result":"success", "outputs":{"skip":",test,", "report":first_report.to_string()}},
        "test": {"result":"skipped", "outputs":{}}
    })).unwrap()).unwrap();
    let verified = stoop()
        .env("GITHUB_SHA", &first)
        .env("GITHUB_RUN_ID", "99")
        .env("GITHUB_RUN_ATTEMPT", "1")
        .args(["ci", "verify", "--needs"])
        .arg(&needs)
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert!(
        verified.status.success(),
        "verify: {} {}",
        String::from_utf8_lossy(&verified.stdout),
        String::from_utf8_lossy(&verified.stderr)
    );
    assert!(!state.lock().unwrap().key_queries.is_empty());
    skipped(plan("key-plan-sibling", &first));
    state.lock().unwrap().proof_reads = 0;
    kept(plan("key-plan-download-cap", &first));
    assert_eq!(
        state.lock().unwrap().proof_reads,
        8,
        "planner must stop before fetching the ninth proof"
    );
    fs::write(root.join("setup.sh"), "echo changed setup\n").unwrap();
    let changed_setup_input = commit("changed declared setup input");
    kept(plan("key-plan", &changed_setup_input));
    fs::write(root.join("setup.sh"), "echo initial setup\n").unwrap();
    let restored_setup_input = commit("restore declared setup input");
    skipped(plan("key-plan", &restored_setup_input));
    state.lock().unwrap().scenario = "key-plan-sibling-live".into();
    let failed = stoop()
        .env("STOOP_FULL", "1")
        .env("TEST_FAIL", "1")
        .env("STOOP_PASS_SEALED", "1")
        .env("STOOP_PASS_MODE", "on")
        .env("STOOP_PASS", &socket)
        .env("GITHUB_JOB", "test")
        .env("GITHUB_RUN_ID", "12")
        .env("GITHUB_RUN_ATTEMPT", "1")
        .env("GITHUB_SHA", &restored_setup_input)
        .env("GITHUB_WORKFLOW_SHA", &restored_setup_input)
        .arg("sh")
        .arg(dir.0.join("script"))
        .output()
        .unwrap();
    assert!(!failed.status.success(), "failure control succeeded");
    {
        let service = state.lock().unwrap();
        let envelope = service.envelopes.values().next().unwrap();
        assert!(
            service
                .key_contests
                .iter()
                .any(|request| request["key"] == envelope["key"]
                    && request["signature"] == envelope["signature"]),
            "failure did not contest the recorded pass: {:?}",
            service.key_contests
        );
        let sibling = format!("s-{}", "1".repeat(64));
        let different = format!("s-{}", "2".repeat(64));
        assert!(service.key_contests.iter().any(|request|
            request["key"] == envelope["key"] && request["signature"] == sibling),
            "failure did not contest the matching sibling: {:?}", service.key_contests);
        assert!(
            !service
                .key_contests
                .iter()
                .any(|request| request["key"] == envelope["key"]
                    && request["signature"] == different),
            "failure contested a different-content pass: {:?}",
            service.key_contests
        );
    }
    kept(plan("key-plan-sibling-live", &restored_setup_input));
    state.lock().unwrap().key_contests.clear();
    let original_workflow = fs::read_to_string(root.join(workflow)).unwrap();
    let extra_job = format!("{original_workflow}\n  unrelated:\n    runs-on: {runner}\n    steps:\n      - run: echo unrelated\n");
    fs::write(root.join(workflow), extra_job).unwrap();
    let other_job = commit("unrelated job");
    skipped(plan("key-plan", &other_job));
    let setup_changed = original_workflow.replace(
        "      - name: Check input",
        "      - run: echo setup\n        shell: bash\n      - name: Check input",
    );
    assert_ne!(setup_changed, original_workflow);
    fs::write(root.join(workflow), &setup_changed).unwrap();
    let new_setup = commit("different setup");
    kept(plan("key-plan", &new_setup));
    state.lock().unwrap().scenario = "runtime-replay".into();
    let replay = stoop()
        .env("STOOP_STORE", dir.0.join("replay-store"))
        .env("STOOP_PASS_SEALED", "1")
        .env("STOOP_PASS_MODE", "on")
        .env("STOOP_PASS", &socket)
        .env("GITHUB_JOB", "test")
        .env("GITHUB_RUN_ID", "11")
        .env("GITHUB_RUN_ATTEMPT", "1")
        .env("GITHUB_SHA", &new_setup)
        .env("GITHUB_WORKFLOW_SHA", &new_setup)
        .arg("sh")
        .arg(dir.0.join("script"))
        .output()
        .unwrap();
    assert!(
        replay.status.success(),
        "{}",
        String::from_utf8_lossy(&replay.stderr)
    );
    assert!(
        state
            .lock()
            .unwrap()
            .uses
            .iter()
            .any(|request| request["replay"] == true
                && request["environment"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("je-"))),
        "replay did not record a witness"
    );
    state.lock().unwrap().key_witness =
        Some(json!({"run_id":"11","run_attempt":1,"sha":new_setup,"job_id":"21"}));
    skipped(plan("key-plan", &new_setup));
    fs::write(root.join(workflow), &original_workflow).unwrap();
    let restored = commit("restore setup");
    state.lock().unwrap().key_witness =
        Some(json!({"run_id":"10","run_attempt":1,"sha":first,"job_id":"20"}));
    skipped(plan("key-plan", &restored));
    let runner_changed =
        original_workflow.replace(&format!("runs-on: {runner}"), "runs-on: ubuntu-22.04");
    fs::write(root.join(workflow), runner_changed).unwrap();
    let runner_commit = commit("different runner");
    kept(plan("key-plan", &runner_commit));
    let env_changed = original_workflow.replace(
        &format!("runs-on: {runner}"),
        &format!("runs-on: {runner}\n    env:\n      MODE: changed"),
    );
    fs::write(root.join(workflow), env_changed).unwrap();
    let env_commit = commit("different job env");
    kept(plan("key-plan", &env_commit));
    let secret_setup = original_workflow.replace(
        "      - name: Check input",
        "      - run: echo ${{ vars.CONFIG }}\n      - name: Check input",
    );
    fs::write(root.join(workflow), secret_setup).unwrap();
    let secret_commit = commit("unverifiable setup");
    kept(plan("key-plan", &secret_commit));
    fs::write(
        root.join(workflow),
        format!("{original_workflow}      - run: echo trailing\n"),
    )
    .unwrap();
    let trailing = commit("untraced trailing step");
    kept(plan("key-plan", &trailing));
    fs::write(root.join(workflow), &original_workflow).unwrap();
    let restored = commit("restore workflow");
    skipped(plan("key-plan", &restored));
    // Setup generates the planner for a literal matrix from the unplanned job.
    let wire = |version: &str| {
        let matrix = text.replace(
            &format!("runs-on: {runner}"),
            &format!("runs-on: {runner}\n    strategy:\n      matrix:\n        version: [{version}]\n    env:\n      STOOP_MATRIX_CONTEXT: ${{{{ toJSON(matrix) }}}}"),
        );
        assert_ne!(matrix, text);
        fs::write(root.join(workflow), matrix).unwrap();
        let output = stoop()
            .args(["ci", "setup", "--write", "--action-ref", "v0"])
            .args(["--optional-matrix", "test"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let wired = fs::read_to_string(root.join(workflow)).unwrap();
        let command = "stoop plan --ci --format github";
        assert!(wired.contains(command), "{wired}");
        assert!(wired.contains("matrix: ${{ toJSON(matrix) }}"), "{wired}");
        let flags = " --neutral-setup test --setup-input setup.sh";
        let wired = wired.replace(command, &format!("{command}{flags}"));
        fs::write(root.join(workflow), wired).unwrap();
    };
    wire("alpha");
    let matrix_alpha = commit("matrix alpha");
    state.lock().unwrap().scenario = "matrix-record".into();
    let matrix_value = json!({"version":"alpha"}).to_string();
    let matrix_record = stoop()
        .env("STOOP_STORE", dir.0.join("matrix-store"))
        .env("STOOP_PASS_SEALED", "1")
        .env("STOOP_PASS_MODE", "on")
        .env("STOOP_PASS", &socket)
        .env("GITHUB_JOB", "test")
        .env("GITHUB_RUN_ID", "13")
        .env("GITHUB_RUN_ATTEMPT", "1")
        .env("GITHUB_SHA", &matrix_alpha)
        .env("GITHUB_WORKFLOW_SHA", &matrix_alpha)
        .env("STOOP_MATRIX", &matrix_value)
        .env("STOOP_MATRIX_CONTEXT", &matrix_value)
        .arg("sh")
        .arg(dir.0.join("script"))
        .output()
        .unwrap();
    assert!(
        matrix_record.status.success(),
        "{}",
        String::from_utf8_lossy(&matrix_record.stderr)
    );
    state.lock().unwrap().key_witness =
        Some(json!({"run_id":"13","run_attempt":1,"sha":matrix_alpha,"job_id":"23"}));
    skipped(plan("key-plan", &matrix_alpha));
    wire("beta");
    let matrix_beta = commit("matrix beta");
    kept(plan("key-plan", &matrix_beta));
    fs::write(root.join(workflow), &original_workflow).unwrap();
    let restored = commit("restore non-matrix job");
    state.lock().unwrap().key_witness =
        Some(json!({"run_id":"10","run_attempt":1,"sha":first,"job_id":"20"}));
    skipped(plan("key-plan", &restored));
    kept(plan("key-plan-contested", &restored));
    kept(plan("key-plan-contest-refresh", &restored));
    kept(plan("key-plan-reject", &restored));
    state.lock().unwrap().key_witness = None;
    kept(plan("key-plan", &restored));
    state.lock().unwrap().key_witness =
        Some(json!({"run_id":"99","run_attempt":1,"sha":restored,"job_id":"20"}));
    kept(plan("key-plan", &restored));
    state.lock().unwrap().key_witness =
        Some(json!({"run_id":"10","run_attempt":1,"sha":first,"job_id":"20"}));
    fs::write(root.join("unrelated"), "new unrelated file").unwrap();
    let unrelated = commit("unrelated");
    skipped(plan("key-plan", &unrelated));
    fs::write(root.join("input"), "test:\n\t@printf 'changed\\n'\n").unwrap();
    let changed = commit("change input");
    kept(plan("key-plan", &changed));
    let _ = UnixStream::connect(&socket);
    worker.join().unwrap();
}

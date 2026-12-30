//! `stoop pass record --publish` on this machine, then `stoop plan --ci` as the
//! runner: a real relay holds the service key, the service itself is unreachable.
//! On macOS the runner is Linux, so this covers the portable guards too.
#![cfg(unix)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const STOOP: &str = env!("CARGO_BIN_EXE_stoop");
const PLAIN_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

struct World {
    // Short, so the relay's socket path fits.
    dir: PathBuf,
    socket: PathBuf,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.command(STOOP).args(["relay", "stop"]).output();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

impl World {
    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("PATH", PLAIN_PATH)
            .env("HOME", &self.dir)
            .env("XDG_CONFIG_HOME", self.dir.join("config"))
            .env("RUNNER_TEMP", self.dir.join("rt"))
            .env("STOOP_REPORT", "off")
            .env("GIT_CONFIG_NOSYSTEM", "1");
        command
    }

    fn git(&self, repo: &Path, args: &[&str]) -> String {
        let out = self
            .command("git")
            .current_dir(repo)
            .args(["-c", "core.hooksPath=/dev/null", "-c", "user.name=test"])
            .args(["-c", "user.email=test@example.invalid"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {}", text(&out));
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn origin(&self) -> PathBuf {
        self.dir.join("owner/repo.git")
    }

    fn commit(&self, message: &str) {
        let dev = self.dir.join("dev");
        self.git(&dev, &["add", "-A"]);
        self.git(&dev, &["commit", "-qm", message]);
        self.git(&dev, &["push", "-q", "origin", "main"]);
    }

    /// The plan step's `skip` output and summary, for a fresh checkout of main.
    fn plan(&self, event: &str) -> (String, String, String) {
        self.plan_with(event, &[])
    }

    /// `plan` on a runner that also has `runner_env` set.
    fn plan_with(&self, event: &str, runner_env: &[(&str, &str)]) -> (String, String, String) {
        self.plan_of("main", event, runner_env)
    }

    /// `plan_with` for a pushed branch.
    fn plan_of(
        &self,
        branch: &str,
        event: &str,
        runner_env: &[(&str, &str)],
    ) -> (String, String, String) {
        let ci = self.dir.join("ci");
        let _ = fs::remove_dir_all(&ci);
        let origin = self.origin();
        let origin_path = origin.to_str().unwrap();
        self.git(&self.dir, &["clone", "-q", "-b", branch, origin_path, "ci"]);
        self.git(
            &ci,
            &[
                "remote",
                "set-url",
                "origin",
                "https://github.com/owner/repo",
            ],
        );
        let sha = self.git(&ci, &["rev-parse", "HEAD"]);
        let (output, summary) = (self.dir.join("output"), self.dir.join("summary"));
        fs::write(&output, "").unwrap();
        fs::write(&summary, "").unwrap();
        let mut command = self.command(STOOP);
        self.runner(&mut command, &sha);
        let out = command
            .current_dir(&ci)
            .env("STOOP_PASS_SEALED", "1")
            .env("STOOP_PASS_MODE", "on")
            .env("STOOP_PASS", &self.socket)
            .env("STOOP_TEST_PASS_REMOTE", &origin)
            .env("GITHUB_EVENT_NAME", event)
            .env("GITHUB_OUTPUT", &output)
            .env("GITHUB_STEP_SUMMARY", &summary)
            .envs(runner_env.iter().copied())
            .args([
                "plan",
                "--ci",
                "--format",
                "github",
                "--neutral-setup",
                "unit",
            ])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", text(&out));
        let output = fs::read_to_string(output).unwrap();
        let skip = output
            .lines()
            .find_map(|line| line.strip_prefix("skip="))
            .expect("skip output")
            .to_owned();
        let report = output
            .lines()
            .find_map(|line| line.strip_prefix("report="))
            .expect("report output");
        fs::write(
            self.dir.join("needs.json"),
            format!(
                r#"{{"stoop-plan":{{"result":"success","outputs":{{"skip":"{skip}","report":{}}}}},"unit":{{"result":"skipped","outputs":{{}}}}}}"#,
                serde_json::to_string(report).unwrap()
            ),
        )
        .unwrap();
        (skip, fs::read_to_string(summary).unwrap(), text(&out))
    }

    fn runner(&self, command: &mut Command, sha: &str) {
        fs::write(self.dir.join("event"), "{}").unwrap();
        command
            .env("GITHUB_ACTIONS", "true")
            .env("GITHUB_REPOSITORY", "owner/repo")
            .env("GITHUB_SERVER_URL", "https://github.com")
            .env(
                "GITHUB_WORKFLOW_REF",
                "owner/repo/.github/workflows/check.yml@refs/heads/main",
            )
            .env("GITHUB_SHA", sha)
            .env("GITHUB_WORKFLOW_SHA", sha)
            .env("GITHUB_WORKSPACE", self.dir.join("ci"))
            .env("GITHUB_EVENT_PATH", self.dir.join("event"))
            .env("GITHUB_REF_NAME", "main")
            .env("GITHUB_JOB", "stoop-plan")
            .env("GITHUB_RUN_ID", "99")
            .env("GITHUB_RUN_ATTEMPT", "1")
            .env("STOOP_STORE", self.dir.join("store"));
    }

    fn record(&self) -> String {
        let out = self.try_record();
        assert!(out.status.success(), "{}", text(&out));
        text(&out)
    }

    fn try_record(&self) -> Output {
        self.command(STOOP)
            .current_dir(self.dir.join("dev"))
            .env("DEV_TOKEN", "developer-secret")
            // What the plan job wrote for the action to publish.
            .env(
                "STOOP_TEST_PASS_CI",
                self.dir.join("rt/stoop/signed-ci.json"),
            )
            .args(["pass", "record", "unit/unit", "--publish"])
            .output()
            .unwrap()
    }

    /// An origin, a developer checkout with the workflow and `input`, a relay, and
    /// the recipient CI prints. The developer has no signing key yet.
    fn bare(name: &str, workflow: &str) -> (Self, String) {
        let dir = PathBuf::from(format!("/tmp/stoop-signed-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("rt")).unwrap();
        fs::create_dir_all(dir.join("owner")).unwrap();
        let world = World {
            socket: dir.join("rt/stoop/relay.sock"),
            dir,
        };
        let origin = world.origin();
        world.git(
            &world.dir,
            &[
                "init",
                "-q",
                "--bare",
                "-b",
                "main",
                origin.to_str().unwrap(),
            ],
        );
        world.git(&world.dir, &["init", "-q", "-b", "main", "dev"]);
        let dev = world.dir.join("dev");
        world.git(&dev, &["remote", "add", "origin", origin.to_str().unwrap()]);
        fs::create_dir_all(dev.join(".github/workflows")).unwrap();
        fs::write(dev.join("input"), "hello\n").unwrap();
        fs::write(dev.join(".github/workflows/check.yml"), workflow).unwrap();
        world.commit("workflow");

        let key = format!("stoopsk1_{}", "A".repeat(43));
        let relay = world
            .command(STOOP)
            .env("STOOP_SECRET_KEY", key)
            .args(["relay", "start", "--url", "http://127.0.0.1:1", "--sealed"])
            .output()
            .unwrap();
        assert!(relay.status.success(), "{}", text(&relay));

        let (skip, _, log) = world.plan("push");
        assert_eq!(skip, ",", "{log}");
        let recipient = log
            .lines()
            .find_map(|line| line.strip_prefix("stoop: signed pass recipient "))
            .unwrap_or_else(|| panic!("no recipient: {log}"))
            .to_owned();
        (world, recipient)
    }

    /// `bare` with the developer's signing key made, and returned.
    fn new(name: &str, workflow: &str) -> (Self, String, String) {
        let (world, recipient) = Self::bare(name, workflow);
        let keygen = world
            .command(STOOP)
            .current_dir(world.dir.join("dev"))
            .args(["pass", "keygen"])
            .output()
            .unwrap();
        assert!(keygen.status.success(), "{}", text(&keygen));
        let signer = String::from_utf8(keygen.stdout).unwrap().trim().to_owned();
        (world, recipient, signer)
    }
}

fn workflow(command: &str, shell: &str) -> String {
    // Only macOS can record for another platform, so elsewhere the job runs on
    // the recording machine's.
    let runner = if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        "ubuntu-24.04-arm"
    } else {
        "ubuntu-latest"
    };
    let checkout = "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n";
    let action = |scope: &str| {
        format!("      - uses: jwaldrip/stoop@v0\n        with:\n          scope: {scope}\n")
    };
    format!(
        "name: Check\non: push\njobs:\n  stoop-plan:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n    outputs:\n      skip: ${{{{ steps.plan.outputs.skip }}}}\n    steps:\n{checkout}{}      - id: plan\n        shell: bash\n        run: stoop plan --ci --format github --neutral-setup unit\n  unit:\n    needs: [stoop-plan]\n    if: ${{{{ !cancelled() && (needs.stoop-plan.result != 'success' || !contains(needs.stoop-plan.outputs.skip, ',unit,')) }}}}\n    runs-on: {runner}\n    steps:\n{checkout}{}      - name: Check input\n        run: {command}\n        shell: {shell}\n",
        action("stoop-plan"),
        action("unit"),
    )
}

#[test]
fn without_a_policy_or_keygen_a_recorded_pass_skips_the_leg() {
    if !cfg!(debug_assertions) {
        return;
    }
    let (world, _) = World::bare("zero", &workflow("cat input", "stoop sh {0}"));
    let dev = world.dir.join("dev");
    fs::remove_file(dev.join("input")).unwrap();
    world.commit("no input");
    // The first use makes the key, and a failure nothing needs cancelling is kept.
    let failed = text(&world.try_record());
    assert!(
        failed.contains("created your signing key ed25519:"),
        "{failed}"
    );
    assert!(failed.contains("CI would run it: the command"), "{failed}");
    assert!(!failed.contains("published refs/"), "{failed}");

    fs::write(dev.join("input"), "hello\n").unwrap();
    world.commit("input");
    let recorded = world.record();
    assert!(
        recorded.contains("CI would skip this command"),
        "{recorded}"
    );
    let (skip, summary, log) = world.plan("push");
    assert_eq!(skip, ",unit,", "{log}{summary}");

    // Only another platform's pass is refused for naming the platform, and only
    // macOS can record one.
    if cfg!(target_os = "macos") {
        fs::write(dev.join("input"), "process.platform\n").unwrap();
        world.commit("platform");
        let refused = text(&world.try_record());
        assert!(
            refused.contains("input asks which platform it runs on"),
            "{refused}"
        );
        assert!(!refused.contains("published refs/"), "{refused}");
        assert_eq!(world.plan("push").0, ",");
        fs::write(dev.join("input"), "hello\n").unwrap();
        world.commit("input back");
    }

    // A default branch that lists another key refuses this one, and a branch
    // cannot bring the trust back by deleting the file.
    let other = format!(
        "version = 1\n[signers.other]\nkey = \"ed25519:{}\"\nlegs = [\"unit/*\"]\n",
        "A".repeat(43)
    );
    fs::write(dev.join(".stoop-passes.toml"), other).unwrap();
    world.commit("list another key");
    let (skip, _, log) = world.plan("push");
    assert_eq!(skip, ",", "{log}");
    world.git(&dev, &["checkout", "-qb", "drop"]);
    world.git(&dev, &["rm", "-q", ".stoop-passes.toml"]);
    world.git(&dev, &["commit", "-qm", "drop the policy"]);
    world.git(&dev, &["push", "-q", "origin", "drop"]);
    let out = world.try_record();
    assert!(!out.status.success(), "{}", text(&out));
    assert!(
        text(&out).contains("does not trust your key"),
        "{}",
        text(&out)
    );
    let (skip, _, log) = world.plan_of("drop", "push", &[]);
    assert_eq!(skip, ",", "{log}");
}

fn policy(recipient: &str, signer: &str, run: &str, prepare: &str) -> String {
    // A policy that lists no runner variables is one `record` will not vouch for.
    let listed = if prepare.contains("runner_variables") {
        ""
    } else {
        "runner_variables = [\"CI\"]\n"
    };
    format!(
        "version = 1\nrepository = \"owner/repo\"\nrecipient = \"{recipient}\"\nworkflow = \".github/workflows/check.yml\"\n{listed}{prepare}[signers.dev]\nkey = \"{signer}\"\nlegs = [\"unit/*\"]\n[portable.\"unit/unit\"]\nrun = '{run}'\nhost_tools = [\"bash\", \"cat\"]\nreason = \"reads one repository file\"\n"
    )
}

#[test]
fn a_leg_of_two_commands_needs_both_passes_under_the_repositorys_salt() {
    // The sealed relay override and the test remote exist in debug builds only.
    if !cfg!(debug_assertions) {
        return;
    }
    let two = "cat input\n        working-directory: sub\n        shell: stoop sh {0}\n      - name: Again\n        run: cat input";
    let (world, recipient, signer) = World::new("salted", &workflow(two, "stoop sh {0}"));
    let dev = world.dir.join("dev");
    let policy = policy(&recipient, &signer, "cat input", "");
    fs::write(dev.join(".stoop-passes.toml"), policy).unwrap();
    fs::create_dir(dev.join("sub")).unwrap();
    fs::write(dev.join("sub/other"), "kept\n").unwrap();
    world.commit("policy");
    let salt = [("STOOP_ENV_SALT", "pepper")];
    let record = || {
        let out = world
            .command(STOOP)
            .current_dir(&dev)
            .envs(salt)
            .args(["pass", "record", "unit/unit", "--publish"])
            .output()
            .unwrap();
        text(&out)
    };

    // The first command fails, so CI would not start the second command either.
    let recorded = record();
    assert!(
        recorded.contains("CI would run it: the command"),
        "{recorded}"
    );
    assert_eq!(recorded.matches("stoop: run sh-").count(), 1, "{recorded}");
    assert_eq!(world.plan_with("push", &salt).0, ",");

    fs::write(dev.join("sub/input"), "hello\n").unwrap();
    world.commit("input");
    let recorded = record();
    assert!(
        recorded.contains("CI would skip 2 of 2 recorded commands"),
        "{recorded}"
    );
    let (skip, _, log) = world.plan_with("push", &salt);
    assert_eq!(skip, ",unit,", "{log}");
    let sha = world.git(&world.dir.join("ci"), &["rev-parse", "HEAD"]);
    let mut verify = world.command(STOOP);
    world.runner(&mut verify, &sha);
    let verify = verify
        .current_dir(world.dir.join("ci"))
        .args(["ci", "verify", "--needs"])
        .arg(world.dir.join("needs.json"))
        .output()
        .unwrap();
    assert!(verify.status.success(), "{}", text(&verify));
    let shown = text(&verify);
    assert_eq!(shown.matches("refs/stoop-passes/").count(), 2, "{shown}");
}

#[test]
fn a_published_pass_skips_the_leg_until_its_inputs_or_trust_change() {
    // The sealed relay override and the test remote exist in debug builds only.
    if !cfg!(debug_assertions) {
        return;
    }
    let (world, recipient, signer) = World::new("basic", &workflow("cat input", "stoop sh {0}"));
    let dev = world.dir.join("dev");
    let policy = |signer: &str| policy(&recipient, signer, "cat input", "");
    fs::write(dev.join(".stoop-passes.toml"), policy(&signer)).unwrap();
    world.commit("policy");

    let recorded = world.record();
    assert!(
        recorded.contains("CI would skip this command"),
        "{recorded}"
    );

    for event in ["push", "pull_request", "merge_group", "schedule"] {
        let (skip, summary, log) = world.plan(event);
        assert_eq!(skip, ",unit,", "{event}: {log}");
        assert!(summary.contains("skip, signed by dev on "), "{summary}");
    }
    let sha = world.git(&world.dir.join("ci"), &["rev-parse", "HEAD"]);
    let mut verify = world.command(STOOP);
    world.runner(&mut verify, &sha);
    let verify = verify
        .current_dir(world.dir.join("ci"))
        .args(["ci", "verify", "--needs"])
        .arg(world.dir.join("needs.json"))
        .output()
        .unwrap();
    assert!(verify.status.success(), "{}", text(&verify));

    fs::write(dev.join("input"), "changed\n").unwrap();
    world.commit("input");
    let (skip, _, log) = world.plan("push");
    assert_eq!(skip, ",", "{log}");
    assert!(log.contains("input changed"), "{log}");

    // A fresh pass for the new input, then the signer loses trust on main.
    world.record();
    assert_eq!(world.plan("push").0, ",unit,");
    fs::write(
        dev.join(".stoop-passes.toml"),
        policy(&signer).replace("unit/*", "other/*"),
    )
    .unwrap();
    world.commit("trust");
    let (skip, _, log) = world.plan("push");
    assert_eq!(skip, ",", "{log}");
    assert!(log.contains("not trusted for this leg"), "{log}");
}

/// Branch code that runs while recording sees none of the developer's
/// environment or files, and a command behaves as its job sets it: telemetry is
/// not forced off.
#[test]
fn recording_isolates_preparation_and_keeps_the_jobs_environment() {
    if !cfg!(debug_assertions) {
        return;
    }
    // A file the inventory writes is absent from a CI leg, so it is absent here too.
    let command = r#"test -z "$DO_NOT_TRACK" && test ! -e made && cat input"#;
    let (world, recipient, signer) = World::new("isolation", &workflow(command, "stoop sh {0}"));
    let secret = world.dir.join("credentials");
    fs::write(&secret, "developer-secret\n").unwrap();
    let prepare = format!(
        "[prepare]\ninventory = [[\"sh\", \"-c\", \"echo x >made\"]]\nsetup = [[\"sh\", \"-c\", 'test -z \"$DEV_TOKEN\" && ! cat {}']]\n",
        secret.display()
    );
    fs::write(
        world.dir.join("dev/.stoop-passes.toml"),
        policy(&recipient, &signer, command, &prepare),
    )
    .unwrap();
    world.commit("policy");

    let recorded = world.record();
    assert!(
        recorded.contains("CI would skip this command"),
        "{recorded}"
    );
    assert!(!recorded.contains("\ndeveloper-secret"), "{recorded}");
    assert_eq!(world.plan("push").0, ",unit,");
}

/// A leg that runs past `--limit` is stopped with everything it started, and
/// publishes nothing.
#[test]
fn a_recording_stops_at_its_time_limit() {
    if !cfg!(debug_assertions) {
        return;
    }
    let command = "sleep 4711";
    let (world, recipient, signer) = World::new("limit", &workflow(command, "stoop sh {0}"));
    let policy =
        policy(&recipient, &signer, command, "").replace("\"cat\"]", "\"cat\", \"sleep\"]");
    fs::write(world.dir.join("dev/.stoop-passes.toml"), policy).unwrap();
    world.commit("policy");

    let out = world
        .command(STOOP)
        .current_dir(world.dir.join("dev"))
        .args(["pass", "record", "unit/unit", "--publish", "--limit", "3s"])
        .output()
        .unwrap();
    let log = text(&out);
    assert!(!out.status.success(), "{log}");
    assert!(log.contains("past the time limit"), "{log}");
    assert!(!log.contains("published refs/"), "{log}");
    let left = world
        .command("pgrep")
        .args(["-f", "^sleep 4711$"])
        .output()
        .unwrap();
    assert!(!left.status.success(), "still running: {}", text(&left));
}

/// A command that may see something only the runner has is run there: a
/// variable its files name, or the path of the runner's checkout.
#[test]
fn a_pass_that_may_depend_on_the_runner_is_refused() {
    if !cfg!(debug_assertions) {
        return;
    }
    let (world, recipient, signer) = World::new("runner", &workflow("cat input", "stoop sh {0}"));
    let dev = world.dir.join("dev");
    fs::write(
        dev.join(".stoop-passes.toml"),
        policy(&recipient, &signer, "cat input", ""),
    )
    .unwrap();
    fs::write(dev.join("input"), "the extra suite needs IMAGE_FEATURE\n").unwrap();
    world.commit("policy");
    world.record();
    let (skip, _, log) = world.plan_with("push", &[("IMAGE_FEATURE", "1")]);
    assert_eq!(skip, ",", "{log}");
    assert!(
        log.contains("IMAGE_FEATURE is set only on the runner and input names it"),
        "{log}"
    );
    // Once the recording machine knows the variable, it refuses the pass itself.
    assert_eq!(world.plan("push").0, ",unit,");
    fs::write(
        dev.join(".stoop-passes.toml"),
        policy(
            &recipient,
            &signer,
            "cat input",
            "runner_variables = [\"IMAGE_FEATURE\"]\n",
        ),
    )
    .unwrap();
    world.commit("list the variable");
    let recorded = String::from_utf8_lossy(&world.try_record().stderr).into_owned();
    assert!(
        recorded.contains("IMAGE_FEATURE is set only on the runner"),
        "{recorded}"
    );
    fs::write(
        dev.join(".stoop-passes.toml"),
        policy(&recipient, &signer, "cat input", ""),
    )
    .unwrap();

    // A name every GitHub runner sets is refused already when recording.
    fs::write(dev.join("input"), "branch $GITHUB_REF_NAME\n").unwrap();
    world.commit("ref name");
    let recorded = String::from_utf8_lossy(&world.try_record().stderr).into_owned();
    assert!(
        recorded.contains("GITHUB_REF_NAME is set only on the runner"),
        "{recorded}"
    );
    assert_eq!(world.plan("push").0, ",");

    // The runner names its checkout after the repository; a recording clone does
    // not sit there, so a command that checks the path must run in CI.
    let command = r#"test "${GITHUB_WORKSPACE##*/}" = repo && cat input"#;
    fs::write(dev.join("input"), "hello\n").unwrap();
    fs::write(
        dev.join(".github/workflows/check.yml"),
        workflow(command, "stoop sh {0}"),
    )
    .unwrap();
    fs::write(
        dev.join(".stoop-passes.toml"),
        policy(&recipient, &signer, command, ""),
    )
    .unwrap();
    world.commit("workspace");
    let recorded = String::from_utf8_lossy(&world.try_record().stderr).into_owned();
    assert!(
        recorded.contains("GITHUB_WORKSPACE is set only on the runner"),
        "{recorded}"
    );
    assert_eq!(world.plan("push").0, ",");
}

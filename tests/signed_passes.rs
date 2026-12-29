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
        let ci = self.dir.join("ci");
        let _ = fs::remove_dir_all(&ci);
        let origin = self.origin();
        self.git(&self.dir, &["clone", "-q", origin.to_str().unwrap(), "ci"]);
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
        let out = self
            .command(STOOP)
            .current_dir(self.dir.join("dev"))
            .args(["pass", "record", "unit/unit", "--publish"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", text(&out));
        text(&out)
    }
}

fn workflow() -> String {
    let checkout = "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n";
    let action = |scope: &str| {
        format!("      - uses: jwaldrip/stoop@v0\n        with:\n          scope: {scope}\n")
    };
    format!(
        "name: Check\non: push\njobs:\n  stoop-plan:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n    outputs:\n      skip: ${{{{ steps.plan.outputs.skip }}}}\n    steps:\n{checkout}{}      - id: plan\n        shell: bash\n        run: stoop plan --ci --format github --neutral-setup unit\n  unit:\n    needs: [stoop-plan]\n    if: ${{{{ !cancelled() && (needs.stoop-plan.result != 'success' || !contains(needs.stoop-plan.outputs.skip, ',unit,')) }}}}\n    runs-on: ubuntu-latest\n    steps:\n{checkout}{}      - name: Check input\n        run: cat input\n        shell: stoop sh {{0}}\n",
        action("stoop-plan"),
        action("unit"),
    )
}

fn policy(recipient: &str, signer: &str) -> String {
    format!(
        "version = 1\nrepository = \"owner/repo\"\nrecipient = \"{recipient}\"\nworkflow = \".github/workflows/check.yml\"\n[signers.dev]\nkey = \"{signer}\"\nlegs = [\"unit/*\"]\n[portable.\"unit/unit\"]\nrun = \"cat input\"\nhost_tools = [\"bash\", \"cat\"]\nreason = \"reads one repository file\"\n"
    )
}

#[test]
fn a_published_pass_skips_the_leg_until_its_inputs_or_trust_change() {
    // The sealed relay override and the test remote exist in debug builds only.
    if !cfg!(debug_assertions) {
        return;
    }
    let dir = PathBuf::from(format!("/tmp/stoop-signed-{}", std::process::id()));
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
    fs::write(dev.join(".github/workflows/check.yml"), workflow()).unwrap();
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
    let keygen = world
        .command(STOOP)
        .current_dir(&dev)
        .args(["pass", "keygen"])
        .output()
        .unwrap();
    assert!(keygen.status.success(), "{}", text(&keygen));
    let signer = String::from_utf8(keygen.stdout).unwrap().trim().to_owned();
    fs::write(dev.join(".stoop-passes.toml"), policy(&recipient, &signer)).unwrap();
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
        policy(&recipient, &signer).replace("unit/*", "other/*"),
    )
    .unwrap();
    world.commit("trust");
    let (skip, _, log) = world.plan("push");
    assert_eq!(skip, ",", "{log}");
    assert!(log.contains("not trusted for this leg"), "{log}");
}

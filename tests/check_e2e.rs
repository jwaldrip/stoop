#![cfg(unix)]
mod support;

use std::{
    env, fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

const IMAGE: &str = "docker.io/library/ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391";
const BUILD: &str = r#"set -eu
[ "$HOME" = /tmp/stoop/home ]
[ "$PWD" = /tmp/stoop/work ]
[ "$1" = 'a b;$HOME' ]
[ "$CI" = true ]
[ -z "${TEST_HOST_ONLY-}" ]
[ -z "${GITHUB_TOKEN-}" ]
[ "$(id -u):$(id -g)" = 65532:65532 ]
[ -z "${HTTP_PROXY-}${http_proxy-}${HTTPS_PROXY-}${https_proxy-}${NO_PROXY-}${no_proxy-}${FTP_PROXY-}${ftp_proxy-}${ALL_PROXY-}${all_proxy-}" ]
[ ! -e /stoop/out ]
[ ! -e .git ] && [ ! -e untracked ] && [ ! -e foo.txt ] || exit 14
[ -x build ] && [ -L link ] && [ "$(cat link)" = apple ] || exit 15
printf 'checked %s\n' "$(cat Foo.txt)"
printf 'diagnostic\n' >&2
mkdir dist
cp Foo.txt dist/result
printf 'done\n' > report
"#;

// A CLI stand-in for the tests that change remote policy and key state. The
// native test below runs the actual guest script and executable, not this file.
const ENGINE: &str = r#"#!/bin/sh
set -eu
[ "$1" = run ] || exit 0
echo run >> "$CALLS"
for arg do
  case "$arg" in
    type=bind,source=*,target=/stoop/in,readonly) in=${arg#*source=}; in=${in%%,*} ;;
    type=bind,*) exit 70 ;;
  esac
done
tar -xOf "$in/tree.tar" Foo.txt >&2
printf '%s\n' "${GUEST_STATUS-0}"
if [ -n "${FAIL-}" ]; then exit "$FAIL"; fi
if [ -n "${ARTIFACTS-}" ]; then
  cd "$in/.."; mkdir dist; printf result > dist/result; printf 'done\n' > report
  tar --format=ustar -cf - dist report
fi
"#;

fn git(dir: &Path, args: &[&str]) -> String {
    let result = Command::new("git")
        .current_dir(dir)
        .env_clear()
        .env("PATH", env::var_os("PATH").unwrap())
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_ALLOW_PROTOCOL", "file")
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.org",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .unwrap();
    ok(&result);
    String::from_utf8(result.stdout).unwrap().trim().to_owned()
}

fn ok(result: &Output) {
    assert!(result.status.success(), "{result:?}");
}

struct Trial {
    dir: PathBuf,
    source: PathBuf,
    consumer: PathBuf,
    key: String,
    policy: String,
    native: bool,
}

impl Drop for Trial {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Trial {
    fn new(native: bool) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = env::temp_dir().canonicalize().unwrap().join(format!(
            "stoop-check-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        let source = dir.join("source");
        let consumer = dir.join("consumer");
        let platform = if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            "amd64"
        };
        let policy = format!(
            r#"version = 1
repository = "example/sign-check-test"
[checks.build]
image = "{IMAGE}"
platform = "linux/{platform}"
run = ["sh", "build", 'a b;$HOME']
env = {{ CI = "true" }}
outputs = ["dist", "report"]
[checks.lint]
image = "{IMAGE}"
platform = "linux/{platform}"
run = ["cat", "Foo.txt"]
"#
        );
        let mut t = Self {
            dir,
            source,
            consumer,
            key: String::new(),
            policy,
            native,
        };
        git(&t.dir, &["init", "-q", "--bare", "-b", "main", "remote"]);
        git(&t.dir, &["init", "-q", "-b", "main", "source"]);
        git(
            &t.source,
            &[
                "remote",
                "add",
                "origin",
                t.dir.join("remote").to_str().unwrap(),
            ],
        );
        fs::write(t.source.join("Foo.txt"), "apple\n").unwrap();
        fs::write(t.source.join("build"), BUILD).unwrap();
        fs::set_permissions(t.source.join("build"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(t.source.join(".gitattributes"), "Foo.txt export-ignore\n").unwrap();
        symlink("Foo.txt", t.source.join("link")).unwrap();
        fs::create_dir(t.dir.join("bin")).unwrap();
        fs::create_dir(t.dir.join("docker-config")).unwrap();
        fs::write(t.dir.join("docker-config/config.json"),
            r#"{"proxies":{"default":{"httpProxy":"http://test.invalid","httpsProxy":"http://test.invalid","noProxy":"test.invalid","ftpProxy":"http://test.invalid","allProxy":"http://test.invalid"}}}"#).unwrap();
        if !native {
            let docker = t.dir.join("bin/docker");
            fs::write(&docker, ENGINE).unwrap();
            fs::set_permissions(&docker, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let result = t.cmd(false).args(["check", "keygen"]).output().unwrap();
        ok(&result);
        t.key = String::from_utf8(result.stdout).unwrap().trim().to_owned();
        assert!(t.key.starts_with("ed25519:"));
        t.authorize(&t.key, "build", &t.policy);
        fs::write(t.source.join("untracked"), "ignore me").unwrap();
        // The candidate names itself as authorized for both checks. CI must
        // consult the independent, freshly fetched main branch instead.
        let candidate = format!(
            "{}\n[signers.candidate]\nkey='{}'\nchecks=['build','lint']\n",
            t.policy, t.key
        );
        fs::write(t.source.join(".stoop-checks.toml"), candidate).unwrap();
        git(&t.source, &["commit", "-qam", "candidate"]);
        git(
            &t.source,
            &["push", "-q", "origin", "HEAD:refs/heads/candidate"],
        );
        git(&t.dir, &["init", "-q", "consumer"]);
        git(
            &t.consumer,
            &[
                "remote",
                "add",
                "origin",
                t.dir.join("remote").to_str().unwrap(),
            ],
        );
        git(
            &t.consumer,
            &["fetch", "-q", "--depth=1", "origin", "candidate"],
        );
        git(&t.consumer, &["checkout", "-q", "--detach", "FETCH_HEAD"]);
        t
    }

    fn authorize(&self, key: &str, check: &str, definition: &str) {
        let dir = self.dir.join("admin");
        if !dir.exists() {
            git(&self.dir, &["init", "-q", "-b", "main", "admin"]);
        }
        let policy = format!("{definition}\n[signers.host]\nkey='{key}'\nchecks=['{check}']\n");
        fs::write(dir.join(".stoop-checks.toml"), &policy).unwrap();
        git(&dir, &["add", ".stoop-checks.toml"]);
        git(&dir, &["commit", "-qm", "update trust"]);
        git(
            &dir,
            &[
                "push",
                "-q",
                self.dir.join("remote").to_str().unwrap(),
                "main",
            ],
        );
        if !self.source.join(".stoop-checks.toml").exists() {
            fs::write(self.source.join(".stoop-checks.toml"), &policy).unwrap();
            git(&self.source, &["add", "."]);
            git(&self.source, &["commit", "-qm", "initial tree"]);
        }
    }

    fn cmd(&self, consumer: bool) -> Command {
        let mut cmd = support::stoop();
        let mut paths = vec![self.dir.join("bin")];
        paths.extend(env::split_paths(&env::var_os("PATH").unwrap()));
        cmd.env_clear()
            .env("PATH", env::join_paths(paths).unwrap())
            .env(
                "HOME",
                if self.native {
                    PathBuf::from(env::var_os("HOME").unwrap())
                } else {
                    self.dir.clone()
                },
            )
            .env(
                "XDG_CONFIG_HOME",
                self.dir.join(if consumer {
                    "consumer-config"
                } else {
                    "producer-config"
                }),
            )
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_ALLOW_PROTOCOL", "file")
            .env("CALLS", self.dir.join("calls"))
            .env("TEST_HOST_ONLY", "not-guest-data")
            .env("DOCKER_CONFIG", self.dir.join("docker-config"))
            .env("HTTP_PROXY", "http://test.invalid")
            .current_dir(if consumer {
                &self.consumer
            } else {
                &self.source
            });
        cmd
    }

    fn publish(&self, name: &str) -> Command {
        let mut cmd = self.cmd(false);
        cmd.args(["check", "run", name, "--publish"]);
        if !self.native {
            cmd.args(["--engine", "docker"]);
        }
        if name == "build" {
            cmd.env("ARTIFACTS", "1");
        }
        cmd
    }

    fn plan(&self, into: &str) -> Command {
        let mut cmd = self.cmd(true);
        cmd.args([
            "check", "plan", "build", "--trust", "main", "--format", "json", "--into", into,
        ]);
        cmd
    }

    fn assert_plan(&self, output: Output, skip: bool, reason: &str) {
        ok(&output);
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["skip"], skip, "{output:?}");
        assert!(
            json["reason"].as_str().unwrap().contains(reason),
            "{output:?}"
        );
        println!("skip={skip}: {}", json["reason"]);
    }
}

#[test]
fn trust_is_scoped_and_refetched_and_failures_supersede_passes() {
    let t = Trial::new(false);
    t.assert_plan(t.plan("no-result").output().unwrap(), false, "no current");
    let result = t.publish("build").output().unwrap();
    ok(&result);
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("published signed pass"),
        "{result:?}"
    );
    t.assert_plan(
        t.plan("ok")
            .env("GIT_DIR", "missing")
            .env("GIT_INDEX_FILE", "missing")
            .env("GIT_WORK_TREE", "missing")
            .output()
            .unwrap(),
        true,
        "verified",
    );
    assert_eq!(
        fs::read(t.consumer.join("ok/dist/result")).unwrap(),
        b"result"
    );
    t.assert_plan(t.plan("ok").output().unwrap(), false, "install outputs");
    let run = t
        .cmd(true)
        .args([
            "check", "run", "build", "--trust", "main", "--into", "replay",
        ])
        .output()
        .unwrap();
    ok(&run);
    assert_eq!(run.stdout, b"apple\n");
    assert_eq!(fs::read_to_string(t.dir.join("calls")).unwrap(), "run\n");
    for switch in ["STOOP_FULL", "STOOP_OFF", "STOOP_SHADOW"] {
        t.assert_plan(
            t.plan("held").env(switch, "1").output().unwrap(),
            false,
            switch,
        );
    }
    // No event refuses a stored pass, a schedule included.
    t.assert_plan(
        t.plan("scheduled")
            .env("GITHUB_EVENT_NAME", "schedule")
            .output()
            .unwrap(),
        true,
        "verified",
    );
    t.assert_plan(
        t.plan("held")
            .env("GITHUB_ACTIONS", "true")
            .env("GITHUB_SHA", "different")
            .output()
            .unwrap(),
        false,
        "GITHUB_SHA",
    );
    ok(&t.publish("lint").output().unwrap());
    let lint = t
        .cmd(true)
        .args([
            "check", "plan", "lint", "--trust", "main", "--format", "json",
        ])
        .output()
        .unwrap();
    t.assert_plan(lint, false, "no trusted");
    t.authorize(&t.key, "lint", &t.policy);
    t.assert_plan(t.plan("revoked").output().unwrap(), false, "no trusted");
    t.authorize(&t.key, "build", &t.policy.replace("a b;", "edited;"));
    t.assert_plan(t.plan("edited").output().unwrap(), false, "differs");
    t.authorize(&t.key, "build", &t.policy);
    let failure = t
        .publish("build")
        .env("FAIL", "23")
        .env("GUEST_STATUS", "23")
        .output()
        .unwrap();
    assert_eq!(failure.status.code(), Some(23), "{failure:?}");
    t.assert_plan(
        t.plan("failed").output().unwrap(),
        false,
        "reported failure",
    );
    let unavailable = t
        .plan("removed")
        .args(["--remote", "absent"])
        .output()
        .unwrap();
    t.assert_plan(unavailable, false, "configured");
    // Never select a local directory just because its name matches --remote.
    symlink(t.dir.join("remote"), t.consumer.join("absent")).unwrap();
    git(
        &t.consumer,
        &[
            "config",
            "remote.absent.fetch",
            "+refs/heads/*:refs/remotes/absent/*",
        ],
    );
    let local = t
        .plan("path")
        .args(["--remote", "absent"])
        .output()
        .unwrap();
    t.assert_plan(local, false, "configured");
}

#[test]
fn dirty_frozen_tests_and_insecure_or_missing_keys_never_publish() {
    let t = Trial::new(false);
    let missing = t
        .cmd(true)
        .args(["check", "run", "lint", "--publish", "--engine", "docker"])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));
    let key = t.dir.join("producer-config/stoop/check-key");
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    let private = t.publish("build").output().unwrap();
    assert_eq!(private.status.code(), Some(2));
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(t.source.join("build"), "exit 1\n").unwrap();
    fs::write(t.consumer.join("build"), "exit 1\n").unwrap();
    for flag in ["assume-unchanged", "skip-worktree"] {
        for root in [&t.source, &t.consumer] {
            git(root, &["update-index", &format!("--{flag}"), "build"]);
        }
        let result = t.publish("build").output().unwrap();
        assert_eq!(result.status.code(), Some(2));
        t.assert_plan(t.plan("hidden").output().unwrap(), false, "hidden");
        for root in [&t.source, &t.consumer] {
            git(root, &["update-index", &format!("--no-{flag}"), "build"]);
        }
    }
    fs::remove_file(t.consumer.join("build")).unwrap();
    for staged in [false, true] {
        if staged {
            for root in [&t.source, &t.consumer] {
                git(root, &["add", "-u"]);
            }
        }
        let result = t.publish("build").output().unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&result.stderr).contains("tracked files differ"));
        t.assert_plan(
            t.plan("held").output().unwrap(),
            false,
            "tracked files differ",
        );
    }
    assert!(!t.dir.join("calls").exists());
}

#[test]
fn outer_shell_and_run_cannot_cache_a_check() {
    let t = Trial::new(false);
    let binary = env!("CARGO_BIN_EXE_stoop");
    let script = t.dir.join("step.sh");
    fs::write(
        &script,
        format!("'{binary}' 'check' run lint --engine docker\n"),
    )
    .unwrap();
    for _ in 0..2 {
        ok(&t.cmd(false).arg("sh").arg(&script).output().unwrap());
        ok(&t
            .cmd(false)
            .args([
                "run", "--", binary, "check", "run", "lint", "--engine", "docker",
            ])
            .output()
            .unwrap());
    }
    assert_eq!(
        fs::read_to_string(t.dir.join("calls")).unwrap(),
        "run\nrun\nrun\nrun\n"
    );
}

#[test]
#[ignore = "requires Apple container on macOS or Docker on a native Linux runner"]
fn native_container() {
    let t = Trial::new(true);
    let result = t.publish("build").output().unwrap();
    ok(&result);
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("published signed pass"),
        "{result:?}"
    );
    let plan = t.plan("result").output().unwrap();
    assert_eq!(plan.stderr, result.stdout, "{plan:?}");
    assert!(String::from_utf8_lossy(&plan.stderr).contains("checked apple"));
    assert!(String::from_utf8_lossy(&plan.stderr).contains("diagnostic"));
    t.assert_plan(plan, true, "verified");
    assert_eq!(
        fs::read(t.consumer.join("result/dist/result")).unwrap(),
        b"apple\n"
    );
    assert_eq!(
        fs::read(t.consumer.join("result/report")).unwrap(),
        b"done\n"
    );
    println!("replayed log and restored dist/result plus report");
    let output = t.dir.join("decision");
    fs::write(&output, "").unwrap();
    let github = t
        .cmd(true)
        .args([
            "check", "plan", "build", "--trust", "main", "--into", "github", "--format", "github",
        ])
        .env("GITHUB_SHA", git(&t.consumer, &["rev-parse", "HEAD"]))
        .env("GITHUB_ACTIONS", "true")
        .env("GITHUB_OUTPUT", &output)
        .output()
        .unwrap();
    ok(&github);
    assert_eq!(
        fs::read_to_string(&output).unwrap(),
        "check=build\nskip=true\n",
        "{github:?}"
    );
    if let Some(dest) = env::var_os("STOOP_TEST_CHECK_OUTPUT") {
        fs::copy(&output, dest).unwrap();
    }
    fs::write(t.consumer.join("Foo.txt"), "pear\n").unwrap();
    git(&t.consumer, &["commit", "-qam", "new tree"]);
    t.assert_plan(t.plan("changed").output().unwrap(), false, "no current");
    assert!(!t.consumer.join("changed").exists());
}

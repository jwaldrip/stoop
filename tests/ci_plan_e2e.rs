//! The Linux runner records real overlay proofs. Only the Actions API and
//! the relay transport are fixtures; the CLI does all identity and input checks.
#![cfg(target_os = "linux")]
mod support;
use serde_json::{json, Value};
use std::{
    fs,
    io::{Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::PathBuf,
    process::Command,
};
use support::ClearStoopEnv;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn original_log_and_inputs_are_both_required_before_skipping_a_runner() {
    let dir =
        Scratch(std::env::temp_dir().join(format!("stoop-plan-actions-{}", std::process::id())));
    let root = dir.0.join("checkout");
    let store = dir.0.join("store");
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
    let path = ".github/workflows/check.yml";
    let script = "test -s input\nprintf 'checked\\n'\n";
    fs::write(root.join(path), "name: Check\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - name: Check input\n        run: |\n          test -s input\n          printf 'checked\\n'\n").unwrap();
    fs::write(root.join("input"), "first").unwrap();
    fs::write(dir.0.join("script"), script).unwrap();
    fs::write(dir.0.join("event"), "{}").unwrap();
    let stoop = || {
        let mut c = support::stoop();
        c.clear_stoop_env()
            .current_dir(&root)
            .env("HOME", &dir.0)
            .env("STOOP_STORE", &store)
            .env("STOOP_LEARN_VOLATILE", "0")
            .env("STOOP_REPORT", "off")
            .env("PATH", format!("{}:/usr/bin:/bin", dir.0.display()))
            .env("GITHUB_ACTIONS", "true")
            .env("GITHUB_REPOSITORY", "example/project")
            .env("GITHUB_EVENT_NAME", "push")
            .env("GITHUB_EVENT_PATH", dir.0.join("event"))
            .env("GITHUB_SERVER_URL", "https://github.com")
            .env(
                "GITHUB_WORKFLOW_REF",
                format!("example/project/{path}@refs/heads/feature"),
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
            &"a".repeat(40),
        ])
        .output()
        .unwrap();
    assert!(
        setup.status.success(),
        "{}",
        String::from_utf8_lossy(&setup.stderr)
    );
    let commit = || {
        git(&["add", "."]);
        git(&["commit", "-qm", "fixture"]);
        git(&["rev-parse", "HEAD"])
    };
    let old = commit();
    let record = stoop()
        .env("GITHUB_JOB", "test")
        .env("GITHUB_SHA", &old)
        .arg("sh")
        .arg(dir.0.join("script"))
        .output()
        .unwrap();
    let stderr = String::from_utf8(record.stderr).unwrap();
    let receipt = stderr
        .lines()
        .find(|s| s.starts_with("stoop: ci-pass-v1 "))
        .unwrap_or_else(|| panic!("{stderr}"));
    assert_eq!(record.stdout, b"checked\n");
    let inventory: Value = serde_json::from_slice(&setup.stdout).unwrap();
    assert_eq!(inventory[0]["repository"], "example/project");
    assert_eq!(
        inventory[0]["jobs"][0]["legs"][0]["commands"][0],
        receipt.split_ascii_whitespace().nth(4).unwrap()
    );
    let log = dir.0.join("log");
    let recorded =
        format!("2026-01-01T00:00:00.000Z checked\n2026-01-01T00:00:00.001Z {receipt}\n");
    fs::write(&log, &recorded).unwrap();
    let now = Command::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .unwrap();
    let run = json!({"id":10,"path":path,"workflow_id":5,"head_sha":old,"run_attempt":1,"status":"completed","conclusion":"success","event":"push","created_at":String::from_utf8(now.stdout).unwrap().trim(),"repository":{"id":1},"head_repository":{"id":1}});
    for (name, data) in [
        ("repo", json!({"id":1,"full_name":"example/project"})),
        (
            "current",
            json!({"id":99,"workflow_id":5,"path":path,"repository":{"id":1}}),
        ),
        ("workflow", json!({"id":5,"path":path})),
        ("run", run.clone()),
        ("runs", json!({"total_count":1,"workflow_runs":[run]})),
        (
            "jobs",
            json!({"total_count":1,"jobs":[{"id":20,"run_id":10,"run_attempt":1,"name":"test","status":"completed","conclusion":"success","steps":[{"number":3,"name":"Check input","status":"completed","conclusion":"success"}]}]}),
        ),
    ] {
        fs::write(dir.0.join(name), data.to_string()).unwrap();
    }
    let gh = dir.0.join("gh");
    fs::write(
        &gh,
        r#"#!/bin/sh
case "$6" in
  */actions/jobs/20/logs) [ "$7" = --allow-escape-sequences ] || exit 2; name=log;;
  */actions/runs/10/attempts/1/jobs\?*) name=jobs;;
  */actions/workflows/5/runs\?*) name=runs;;
  */actions/workflows/5) name=workflow;;
  */actions/runs/99) name=current;;
  */actions/runs/10) name=run;;
  /repos/example/project) name=repo;;
  *) exit 1;;
esac
exec cat "$HOME/$name"
"#,
    )
    .unwrap();
    fs::set_permissions(gh, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dir.0.join("peer.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let worker = std::thread::spawn(move || {
        for connection in listener.incoming() {
            let mut connection = connection.unwrap();
            let mut size = [0; 4];
            if connection.read_exact(&mut size).is_err() {
                break;
            }
            let mut data = vec![0; u32::from_be_bytes(size) as usize];
            connection.read_exact(&mut data).unwrap();
            let request: Value = serde_json::from_slice(&data).unwrap();
            assert_eq!(request["op"], "pass-find");
            let response = br#"{"status":"hit"}"#;
            connection
                .write_all(&(response.len() as u32).to_be_bytes())
                .unwrap();
            connection.write_all(response).unwrap();
        }
    });
    let plan = |sha: &str, what_if: bool| {
        let mut cmd = stoop();
        cmd.env("GITHUB_JOB", "stoop-plan")
            .env("GITHUB_RUN_ID", "99")
            .env("GITHUB_SHA", sha)
            .env("GITHUB_WORKFLOW_SHA", sha)
            .env("STOOP_PEER_RELAY", "1")
            .env("STOOP_OUTPUTS_RELAY", &socket)
            .args(["plan", "--ci", "--format", "json"]);
        if what_if {
            cmd.arg("--what-if");
        }
        let output = cmd.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    fs::write(root.join("unrelated"), "unchanged work on another revision").unwrap();
    let next = commit();
    let proved = plan(&next, false);
    assert_eq!(proved["skip"], ",test,", "{proved}");
    assert_eq!(
        proved["jobs"][0]["legs"][0]["log"],
        "https://github.com/example/project/actions/runs/10/job/20"
    );
    assert_eq!(plan(&next, true)["skip"], ",");
    fs::remove_file(&log).unwrap();
    assert_eq!(plan(&next, false)["skip"], ",");
    fs::write(&log, recorded).unwrap();
    fs::write(root.join("input"), "").unwrap();
    let changed = plan(&commit(), false);
    assert_eq!(changed["skip"], ",", "{changed}");
    drop(UnixStream::connect(&socket).unwrap());
    worker.join().unwrap();
}

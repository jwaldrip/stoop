#![cfg(unix)]

use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const WORKFLOW: &str = ".github/workflows/ci.yml";
static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Fixture {
    dir: PathBuf,
    needs: Value,
}
impl Fixture {
    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_stoop"));
        command
            .current_dir(&self.dir)
            .env("STOOP_STORE", self.dir.join("runner-temp").join("stoop"))
            .env("GITHUB_SHA", SHA)
            .env("GITHUB_REPOSITORY", "example/project")
            .env("GITHUB_RUN_ID", "101")
            .env("GITHUB_RUN_ATTEMPT", "2")
            .env(
                "GITHUB_WORKFLOW_REF",
                "example/project/.github/workflows/ci.yml@refs/heads/main",
            );
        command
    }
    fn new() -> Self {
        Self::with_two_commands(false)
    }

    fn with_two_commands(two_commands: bool) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "stoop-verify-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(dir.join(".github/workflows")).unwrap();
        let init = Command::new("git")
            .current_dir(&dir)
            .args(["init", "-q"])
            .output()
            .unwrap();
        assert!(
            init.status.success(),
            "{}",
            String::from_utf8_lossy(&init.stderr)
        );
        let remote = Command::new("git")
            .current_dir(&dir)
            .args([
                "remote",
                "add",
                "origin",
                "https://github.com/example/project",
            ])
            .output()
            .unwrap();
        assert!(
            remote.status.success(),
            "{}",
            String::from_utf8_lossy(&remote.stderr)
        );
        let workflow = r#"name: CI
on: push
jobs:
  stoop-plan:
    runs-on: ubuntu-latest
    steps:
      - run: echo plan
  test:
    name: Check ${{ matrix.part }}
    needs: [stoop-plan]
    if: ${{ !cancelled() && needs.stoop-plan.result == 'success' && !contains(needs.stoop-plan.outputs.skip, ',test,') }}
    runs-on: ubuntu-latest
    env:
      STOOP_MATRIX_CONTEXT: ${{ toJSON(matrix) }}
    strategy:
      matrix: ${{ fromJSON(needs.stoop-plan.outputs.matrix-test) }}
    steps:
      - uses: actions/checkout@1111111111111111111111111111111111111111
      - uses: jwaldrip/stoop@1111111111111111111111111111111111111111
        with:
          scope: test
          matrix: ${{ toJSON(matrix) }}
      - run: cargo test
        shell: stoop sh {0}
"#;
        let workflow = if two_commands {
            format!("{workflow}      - run: cargo check\n        shell: stoop sh {{0}}\n")
        } else {
            workflow.to_owned()
        };
        fs::write(dir.join(WORKFLOW), workflow).unwrap();
        fs::write(
            dir.join("universe.json"),
            r#"{"include":[{"part":"a"},{"part":"b"},{"part":"c"}]}"#,
        )
        .unwrap();
        let mut f = Self {
            dir,
            needs: json!({}),
        };
        let matrix = format!("test={}", f.dir.join("universe.json").display());
        let output = f
            .command()
            .args([
                "plan",
                "--ci",
                "--plan-job",
                "stoop-plan",
                "--workflow",
                WORKFLOW,
                "--matrix",
                &matrix,
                "--format",
                "github",
            ])
            .env("STOOP_FULL", "1")
            .env("GITHUB_OUTPUT", f.dir.join("outputs"))
            .env("GITHUB_STEP_SUMMARY", f.dir.join("summary"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let outputs = fs::read_to_string(f.dir.join("outputs"))
            .unwrap()
            .lines()
            .map(|line| {
                let (k, v) = line.split_once('=').unwrap();
                (k.to_owned(), json!(v))
            })
            .collect::<serde_json::Map<_, _>>();
        f.needs = json!({"stoop-plan":{"result":"success","outputs":outputs},"test":{"result":"success"}});
        f
    }
    fn report(&self) -> Value {
        serde_json::from_str(
            self.needs["stoop-plan"]["outputs"]["report"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
    }
    fn set_report(&mut self, report: Value) {
        self.needs["stoop-plan"]["outputs"]["report"] = json!(report.to_string());
    }
    fn verify(&self) -> Output {
        fs::write(self.dir.join("needs.json"), self.needs.to_string()).unwrap();
        let matrix = format!("test={}", self.dir.join("universe.json").display());
        self.command()
            .args([
                "ci",
                "verify",
                "--needs",
                self.dir.join("needs.json").to_str().unwrap(),
                "--plan-job",
                "stoop-plan",
                "--workflow",
                self.dir.join(WORKFLOW).to_str().unwrap(),
                "--matrix",
                &matrix,
                "--format",
                "json",
            ])
            .output()
            .unwrap()
    }
    fn state(&mut self, skipped: usize) {
        let mut report = self.report();
        let job = report["jobs"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|j| j["id"] == "test")
            .unwrap();
        for leg in job["legs"].as_array_mut().unwrap().iter_mut().take(skipped) {
            leg["decision"] = json!("skip");
            leg["would_skip"] = json!(true);
            leg["reason"] = json!("proved");
            leg["log"] = json!("https://github.com/example/project/actions/runs/99/job/123");
        }
        let all = skipped == 3;
        let skip = if all { ",test," } else { "," };
        report["skip"] = json!(skip);
        self.needs["stoop-plan"]["outputs"]["skip"] = json!(skip);
        if all {
            self.needs["test"]["result"] = json!("skipped");
            self.needs["stoop-plan"]["outputs"]
                .as_object_mut()
                .unwrap()
                .remove("matrix-test");
            report["jobs"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|j| j["id"] == "test")
                .unwrap()["emitted_digest"] = Value::Null;
        } else {
            let include = (skipped..3)
                .map(|i| json!({"part": (["a", "b", "c"][i])}))
                .collect::<Vec<_>>();
            let emitted = json!({"include":include}).to_string();
            let digest = format!("e-{}", &blake3::hash(emitted.as_bytes()).to_hex()[..32]);
            self.needs["stoop-plan"]["outputs"]["matrix-test"] = json!(emitted);
            report["jobs"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|j| j["id"] == "test")
                .unwrap()["emitted_digest"] = json!(digest);
        }
        self.set_report(report);
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}
fn code(output: &Output) -> i32 {
    output.status.code().unwrap_or(-1)
}
fn message(output: &Output) -> String {
    format!(
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn accepts_no_partial_and_whole_omission() {
    for skipped in 0..=3 {
        let mut f = Fixture::new();
        f.state(skipped);
        let output = f.verify();
        assert_eq!(code(&output), 0, "{}", message(&output));
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["ok"], true);
        assert_eq!(report["jobs"][0]["universe"], 3);
        assert_eq!(report["omitted"].as_array().unwrap().len(), skipped);
    }
}

#[test]
fn repeated_reuse_sources_survive_verification_for_two_commands() {
    let mut f = Fixture::with_two_commands(true);
    f.state(1);
    let mut report = f.report();
    let job = report["jobs"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|job| job["id"] == "test")
        .unwrap();
    let leg = &mut job["legs"][0];
    // Actions publishes a compact report. Only the checked workflow has the slots.
    assert!(leg.get("commands").is_none());
    leg["reused"] = json!(["98/1", "98/1"]);
    f.set_report(report);
    let output = f.verify();
    assert_eq!(code(&output), 0, "{}", message(&output));
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["omitted"][0]["reused"], json!(["98/1", "98/1"]));
    assert_eq!(
        result["omitted"][0]["log"],
        "https://github.com/example/project/actions/runs/99/job/123"
    );
}

#[test]
fn a_compact_one_command_plan_cannot_claim_two_reuses() {
    let mut f = Fixture::new();
    f.state(1);
    let mut report = f.report();
    let job = report["jobs"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|job| job["id"] == "test")
        .unwrap();
    job["legs"][0]["reused"] = json!(["98/1", "98/1"]);
    f.set_report(report);
    let output = f.verify();
    assert_eq!(code(&output), 1, "{}", message(&output));
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(result["omitted"].as_array().unwrap().is_empty());
}

#[test]
fn invalid_reuse_sources_never_appear_as_omissions() {
    for invalid in [
        json!([]),
        json!(["01/1"]),
        json!(["98/1", "0/1"]),
        json!(["101/1"]),
        json!(["98/1", "98/1", "98/1"]),
        json!(null),
    ] {
        let mut f = Fixture::with_two_commands(true);
        f.state(1);
        let mut report = f.report();
        let job = report["jobs"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|job| job["id"] == "test")
            .unwrap();
        job["legs"][0]["reused"] = invalid;
        f.set_report(report);
        let output = f.verify();
        assert_eq!(code(&output), 1, "{}", message(&output));
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(result["omitted"].as_array().unwrap().is_empty());
    }
}

#[test]
fn reuse_requires_the_actual_command_slots() {
    for commands in [
        json!(null),
        json!([]),
        json!(["forged", "commands"]),
        json!(["one"]),
    ] {
        let mut f = Fixture::with_two_commands(true);
        f.state(1);
        let mut report = f.report();
        let job = report["jobs"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|job| job["id"] == "test")
            .unwrap();
        job["legs"][0]["reused"] = json!(["98/1", "98/1"]);
        job["legs"][0]["commands"] = commands;
        f.set_report(report);
        let output = f.verify();
        assert_eq!(code(&output), 1, "{}", message(&output));
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(result["omitted"].as_array().unwrap().is_empty());
    }
}

#[test]
fn rejects_unaccounted_or_forged_omissions() {
    for scenario in [
        "missing leg",
        "skipped result",
        "current log",
        "what if",
        "plan failure",
        "bad matrix",
        "wrong sha",
        "failed job",
        "missing job",
        "duplicate leg",
        "missing reason",
        "wrong attempt",
        "zero attempt",
        "wrong repository",
        "wrong workflow",
        "wrong plan",
        "bad digest",
        "duplicate skip",
        "empty skip delimiter",
    ] {
        let mut f = Fixture::new();
        f.state(1);
        let mut report = f.report();
        let job_index = report["jobs"]
            .as_array()
            .unwrap()
            .iter()
            .position(|j| j["id"] == "test")
            .unwrap();
        match scenario {
            "missing leg" => {
                report["jobs"][job_index]["legs"]
                    .as_array_mut()
                    .unwrap()
                    .pop();
            }
            "skipped result" => f.needs["test"]["result"] = json!("skipped"),
            "current log" => {
                report["jobs"][job_index]["legs"][0]["log"] =
                    json!("https://github.com/example/project/actions/runs/101/job/123")
            }
            "what if" => report["what_if"] = json!(true),
            "plan failure" => f.needs["stoop-plan"]["result"] = json!("failure"),
            "bad matrix" => {
                let emitted = "{\"include\":[{\"part\":\"c\"}]}";
                f.needs["stoop-plan"]["outputs"]["matrix-test"] = json!(emitted);
                report["jobs"][job_index]["emitted_digest"] = json!(format!(
                    "e-{}",
                    &blake3::hash(emitted.as_bytes()).to_hex()[..32]
                ));
            }
            "wrong sha" => report["sha"] = json!("ffffffffffffffffffffffffffffffffffffffff"),
            "failed job" => f.needs["test"]["result"] = json!("failure"),
            "missing job" => {
                report["jobs"].as_array_mut().unwrap().remove(job_index);
            }
            "duplicate leg" => {
                let leg = report["jobs"][job_index]["legs"][0].clone();
                report["jobs"][job_index]["legs"]
                    .as_array_mut()
                    .unwrap()
                    .push(leg);
            }
            "missing reason" => report["jobs"][job_index]["legs"][0]["reason"] = Value::Null,
            "wrong attempt" => report["run_attempt"] = json!(3),
            "zero attempt" => report["run_attempt"] = json!(0),
            "wrong repository" => report["repository"] = json!("example/other"),
            "wrong workflow" => report["workflow"] = json!(".github/workflows/other.yml"),
            "wrong plan" => report["plan_job"] = json!("other"),
            "bad digest" => report["jobs"][job_index]["universe_digest"] = json!("u-invalid"),
            "duplicate skip" => {
                report["skip"] = json!(",test,test,");
                f.needs["stoop-plan"]["outputs"]["skip"] = json!(",test,test,");
            }
            "empty skip delimiter" => {
                report["skip"] = json!(",,");
                f.needs["stoop-plan"]["outputs"]["skip"] = json!(",,");
            }
            _ => unreachable!(),
        }
        f.set_report(report);
        let output = f.verify();
        assert_eq!(code(&output), 1, "{scenario}: {}", message(&output));
    }
}

#[test]
fn accepts_prior_successful_planner_attempt_on_retry() {
    let mut f = Fixture::new();
    f.state(1);
    let mut report = f.report();
    report["run_attempt"] = json!(1);
    f.set_report(report);
    let output = f.verify();
    assert_eq!(code(&output), 0, "{}", message(&output));
}

#[test]
fn producer_and_verifier_share_checkout_scope() {
    let mut f = Fixture::new();
    f.state(0);
    let output = f.verify();
    assert_eq!(code(&output), 0, "{}", message(&output));

    let matrix = format!("test={}", f.dir.join("universe.json").display());
    let output = f
        .command()
        .env_remove("STOOP_STORE")
        .args([
            "ci",
            "verify",
            "--needs",
            f.dir.join("needs.json").to_str().unwrap(),
            "--plan-job",
            "stoop-plan",
            "--workflow",
            WORKFLOW,
            "--matrix",
            &matrix,
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(code(&output), 1, "{}", message(&output));
}

#[test]
fn rejects_extra_matrix_when_whole_job_is_skipped() {
    let mut f = Fixture::new();
    f.state(3);
    f.needs["stoop-plan"]["outputs"]["matrix-test"] = json!("{\"include\":[{\"part\":\"a\"}]}");
    let output = f.verify();
    assert_eq!(code(&output), 1, "{}", message(&output));
}

#[test]
fn rejects_unexpected_literal_matrix_for_full_run() {
    let mut f = Fixture::new();
    let path = f.dir.join(WORKFLOW);
    let mut workflow = fs::read_to_string(&path).unwrap();
    workflow.push_str(r#"  literal:
    name: Format ${{ matrix.part }}
    needs: [stoop-plan]
    if: ${{ !cancelled() && (needs.stoop-plan.result != 'success' || !contains(needs.stoop-plan.outputs.skip, ',literal,')) }}
    runs-on: ubuntu-latest
    strategy:
      matrix: ${{ fromJSON(needs.stoop-plan.result == 'success' && needs.stoop-plan.outputs.matrix-literal || '{"part":["a","b"]}') }}
    steps:
      - uses: actions/checkout@1111111111111111111111111111111111111111
      - uses: jwaldrip/stoop@1111111111111111111111111111111111111111
        with:
          scope: test
          matrix: ${{ toJSON(matrix) }}
      - run: cargo fmt --check
        shell: stoop sh {0}
"#);
    fs::write(&path, workflow).unwrap();
    fs::remove_file(f.dir.join("outputs")).unwrap();
    let matrix = format!("test={}", f.dir.join("universe.json").display());
    let output = f
        .command()
        .args([
            "plan",
            "--ci",
            "--plan-job",
            "stoop-plan",
            "--workflow",
            WORKFLOW,
            "--matrix",
            &matrix,
            "--format",
            "github",
        ])
        .env("STOOP_FULL", "1")
        .env("GITHUB_OUTPUT", f.dir.join("outputs"))
        .env("GITHUB_STEP_SUMMARY", f.dir.join("summary"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", message(&output));
    let outputs = fs::read_to_string(f.dir.join("outputs"))
        .unwrap()
        .lines()
        .map(|line| {
            let (k, v) = line.split_once('=').unwrap();
            (k.to_owned(), json!(v))
        })
        .collect::<serde_json::Map<_, _>>();
    f.needs = json!({"stoop-plan":{"result":"success","outputs":outputs},
        "test":{"result":"success"}, "literal":{"result":"success"}});
    let baseline = f.verify();
    assert_eq!(code(&baseline), 0, "{}", message(&baseline));
    f.needs["stoop-plan"]["outputs"]["matrix-literal"] = json!("{\"include\":[{\"part\":\"a\"}]}");
    let output = f.verify();
    assert_eq!(code(&output), 1, "{}", message(&output));
}

#[test]
fn rejects_vacuous_coverage() {
    let mut f = Fixture::new();
    fs::write(f.dir.join(WORKFLOW), "name: CI\non: push\njobs:\n  stoop-plan:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo plan\n").unwrap();
    let mut report = f.report();
    report["jobs"] = json!([]);
    f.set_report(report);
    fs::write(f.dir.join("needs.json"), f.needs.to_string()).unwrap();
    let output = f
        .command()
        .args([
            "ci",
            "verify",
            "--needs",
            f.dir.join("needs.json").to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(code(&output), 1, "{}", message(&output));
}

#[test]
fn malformed_inputs_and_missing_universe_are_rejected() {
    let mut f = Fixture::new();
    f.state(1);
    let valid_report = f.report();
    f.needs["stoop-plan"]["outputs"]["report"] = json!("{");
    assert_eq!(code(&f.verify()), 1);
    f.set_report(valid_report);
    fs::write(f.dir.join("needs.json"), f.needs.to_string()).unwrap();
    let output = f
        .command()
        .args([
            "ci",
            "verify",
            "--needs",
            f.dir.join("needs.json").to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(code(&output), 1, "{}", message(&output));
    fs::write(f.dir.join("needs.json"), b"{").unwrap();
    let output = f
        .command()
        .args([
            "ci",
            "verify",
            "--needs",
            f.dir.join("needs.json").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(code(&output), 2, "{}", message(&output));
}

#[test]
fn inventory_drift_and_large_needs_fail_closed() {
    let mut f = Fixture::new();
    f.state(1);
    f.needs["padding"] = json!("é".repeat(150_000));
    let output = f.verify();
    assert_eq!(code(&output), 0, "{}", message(&output));
    fs::write(
        f.dir.join("universe.json"),
        r#"{"include":[{"part":"a"},{"part":"b"},{"part":"d"}]}"#,
    )
    .unwrap();
    assert_eq!(code(&f.verify()), 1);
    fs::write(
        f.dir.join("universe.json"),
        r#"{"include":[{"part":"a"},{"part":"b"},{"part":"c"}]}"#,
    )
    .unwrap();
    let path = f.dir.join(WORKFLOW);
    let text = fs::read_to_string(&path).unwrap().replace("    needs: [stoop-plan]\n", "").replace("    if: ${{ !cancelled() && needs.stoop-plan.result == 'success' && !contains(needs.stoop-plan.outputs.skip, ',test,') }}\n", "");
    fs::write(path, text).unwrap();
    assert_eq!(code(&f.verify()), 1);
}

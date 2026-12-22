#![cfg(unix)]
use serde_json::{json, Value};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn fixture() -> Scratch {
    let dir = std::env::temp_dir().join(format!(
        "stoop-report-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    let gh = dir.join("gh");
    fs::write(&gh, r##"#!/bin/sh
for arg do endpoint="$arg"; done
case "$endpoint" in
  /repos/example/project/actions/runs/101|/repos/example/project/actions/runs/101/attempts/1)
    printf '%s' '{"id":101,"run_attempt":1,"repository":{"full_name":"example/project"},"head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","path":".github/workflows/check.yml","name":"Checks","event":"pull_request","status":"in_progress","conclusion":null,"workflow_id":8,"head_branch":"feature","pull_requests":[{"number":12}],"run_started_at":"2024-01-01T00:00:00Z","updated_at":"2024-01-01T00:01:00Z"}' ;;
  /repos/example/project/actions/runs/102|/repos/example/project/actions/runs/102/attempts/1)
    printf '%s' '{"id":102,"run_attempt":1,"repository":{"full_name":"example/project"},"head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","path":".github/workflows/check.yml","name":"Checks","event":"merge_group","conclusion":"success","run_started_at":"2024-01-01T00:00:00Z","updated_at":"2024-01-01T00:01:00Z"}' ;;
  '/repos/example/project/actions/runs/101/attempts/1/jobs?per_page=50&page=1')
    printf '%s' '{"total_count":6,"jobs":[{"id":201,"run_id":101,"run_attempt":1,"name":"Build","status":"completed","conclusion":"success","started_at":"2024-01-01T00:00:00Z","completed_at":"2024-01-01T00:00:02Z"},{"id":202,"run_id":101,"run_attempt":1,"name":"Unknown","status":"completed","conclusion":"success"},{"id":204,"run_id":101,"run_attempt":1,"name":"Report","status":"in_progress","conclusion":null},
    {"id":205,"run_id":101,"run_attempt":1,"name":"Queued","status":"completed","conclusion":"cancelled","runner_id":0,"runner_name":"","runner_group_id":0,"runner_group_name":"","steps":[],"started_at":"2024-01-01T00:00:00Z","completed_at":"2024-01-01T00:00:50Z"},
    {"id":206,"run_id":101,"run_attempt":1,"name":"Never assigned","status":"completed","conclusion":"cancelled","runner_id":null,"steps":[]},
    {"id":207,"run_id":101,"run_attempt":1,"name":"Interrupted","status":"completed","conclusion":"cancelled","runner_id":42,"steps":[]}]}' ;;
  '/repos/example/project/actions/runs/102/attempts/1/jobs?per_page=50&page=1')
    printf '%s' '{"total_count":1,"jobs":[{"id":203,"run_id":102,"run_attempt":1,"name":"Build","conclusion":"success","started_at":"2024-01-01T00:00:00Z","completed_at":"2024-01-01T00:00:03Z"}]}' ;;
  /repos/example/project/actions/runs/103|/repos/example/project/actions/runs/103/attempts/2)
    printf '%s' '{"id":103,"run_attempt":2,"repository":{"full_name":"example/project"},"head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","path":".github/workflows/check.yml","event":"push","conclusion":"success","run_started_at":"2024-01-01T00:02:00Z","updated_at":"2024-01-01T00:03:00Z"}' ;;
  '/repos/example/project/actions/runs/103/attempts/2/jobs?per_page=25&page=1')
    cat "${0%/*}/jobs.json" ;;
  /repos/example/project/actions/jobs/3*/logs)
    echo "$endpoint" >> "${0%/*}/fetched"
    case "$endpoint" in
      */30[12]/logs)
        echo 'stoop: ci-plan-v1 {"what_if":false,"entry":{"job":"other","name":"Other","key":"job-other","decision":"skip","would_skip":true,"reason":"proved","log":"https://github.com/example/project/actions/runs/101/job/201","commands":[{"key":"omitted","ms":61}],"declared_runner_class":"namespace-linux-amd64-2x4"}}' ;;
      */31[12]/logs)
        echo 'stoop: skip cached: unchanged (8ms)'
        echo 'stoop: ci-time-v3 {"key":"cached","decision":"skip","full_ms":42,"work_ms":0}'
        echo 'stoop: totals {"commands":1,"skipped":1,"ran":0,"recorded":0,"failed":0,"exited_early":0,"command_ms":0,"saved_ms":34,"lookup_ms":8,"would_skip":0,"would_skip_failed":0,"untraced":0}' ;;
      */320/logs)
        echo '/usr/bin/git log -1 --format=%H'
        echo 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        echo 'stoop: run retry: no pass'
        echo 'stoop: ci-time-v3 {"key":"retry","decision":"run","full_ms":17,"work_ms":17}'
        echo 'stoop: totals {"commands":1,"skipped":0,"ran":0,"recorded":1,"failed":0,"exited_early":0,"command_ms":17,"saved_ms":0,"lookup_ms":0,"would_skip":0,"would_skip_failed":0,"untraced":0}' ;;
    esac ;;
  /repos/example/project/actions/jobs/20[456]/logs) touch "$PROBE"; exit 1 ;;
  /repos/example/project/actions/jobs/201/logs)
    cat <<'EOF'
2024-01-01T00:00:00.0000000Z /usr/bin/git log -1 --format=%H
2024-01-01T00:00:00.0000001Z aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
2024-01-01T00:00:00.0000002Z stoop: run build-123: no pass
2024-01-01T00:00:00.0000003Z stoop: totals {"job":"build","commands":1,"skipped":0,"ran":0,"recorded":1,"failed":0,"exited_early":0,"command_ms":42,"saved_ms":0,"lookup_ms":2,"would_skip":0,"would_skip_failed":0,"untraced":0,"plain":0,"off":0,"mode":"on","store":"cold","full":false,"scope":"test"}
2024-01-01T00:00:00.0000004Z stoop: ci-plan-v1 {"what_if":true,"entry":{"job":"build","name":"Build","key":"job-123","decision":"run","would_skip":true,"reason":"proved","log":null}}
EOF
    ;;
  /repos/example/project/actions/jobs/203/logs)
    cat <<'EOF'
2024-01-01T00:00:00.0000000Z /usr/bin/git log -1 --format=%H
2024-01-01T00:00:00.0000001Z aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
2024-01-01T00:00:00.0000002Z stoop: skip build-123: 1 inputs unchanged since yesterday (8ms); the recorded run took 42ms
2024-01-01T00:00:00.0000003Z stoop: totals {"job":"build","commands":1,"skipped":1,"ran":0,"recorded":0,"failed":0,"exited_early":0,"command_ms":0,"saved_ms":42,"lookup_ms":8,"would_skip":0,"would_skip_failed":0,"untraced":0,"plain":0,"off":0,"mode":"on","store":"verified","full":false,"scope":"test"}
2024-01-01T00:00:00.0000004Z stoop: ci-plan-v1 {"what_if":false,"entry":{"job":"other","name":"Other","key":"job-124","decision":"skip","would_skip":true,"reason":"proved","log":"https://github.com/example/project/actions/runs/101/job/201","commands":[{"key":"first","ms":20},{"key":"second","ms":30}],"reused":["99/1","99/1"]}}
EOF
    ;;
  '/repos/example/project/contents/.github/workflows/check.yml?ref=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')
    printf 'name: Checks\non: push\njobs:\n  build:\n    name: Build\n    runs-on: ubuntu-latest\n    steps: []\n  report:\n    name: Report\n    runs-on: ubuntu-latest\n    steps: []\n  other:\n    name: Other\n    needs: build\n    runs-on: ubuntu-latest\n    steps: []\n' ;;
  *) exit 1 ;;
esac
"##).unwrap();
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();
    Scratch(dir)
}
#[test]
fn collect_two_attempts_with_log_gaps_and_planner_states() {
    let d = fixture();
    let output = d.0.join("report.json");
    let status = Command::new(env!("CARGO_BIN_EXE_stoop"))
        .args([
            "report",
            "ci",
            "--repo",
            "example/project",
            "--run",
            "101:1",
            "--compare",
            "102:1",
            "--format",
            "json",
            "--output",
        ])
        .arg(&output)
        .env("PATH", format!("{}:/usr/bin:/bin", d.0.display()))
        .env("PROBE", d.0.join("pending-was-fetched"))
        .env("GITHUB_RUN_ID", "101")
        .env("GITHUB_RUN_ATTEMPT", "1")
        .env("GITHUB_REPOSITORY", "example/project")
        .env("GITHUB_JOB", "report")
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    let report: Value = serde_json::from_slice(&fs::read(output).unwrap()).unwrap();
    assert_eq!(report["schema"], "stoop.ci.report/1");
    assert_eq!(report["runs"][0]["plan"]["state"], "shadow");
    assert_eq!(report["runs"][1]["plan"]["state"], "active");
    assert_eq!(
        report["runs"][1]["plan"]["entries"][0]["reused"],
        json!(["99/1", "99/1"])
    );
    assert_eq!(
        report["runs"][1]["plan"]["entries"][0]["commands"],
        json!([{"key":"first","ms":20},{"key":"second","ms":30}])
    );
    assert_eq!(
        report["runs"][1]["plan"]["entries"][0]["log"],
        "https://github.com/example/project/actions/runs/101/job/201"
    );
    assert_eq!(report["runs"][0]["jobs"][0]["family"], "build");
    assert_eq!(report["runs"][0]["jobs"][0]["commands"][0]["ms"], 42);
    assert_eq!(report["runs"][0]["jobs"][1]["coverage"], "unavailable");
    assert_eq!(report["runs"][0]["jobs"][2]["coverage"], "pending");
    assert_eq!(report["runs"][0]["jobs"][2]["reporter"], true);
    for i in [3, 4] {
        let job = &report["runs"][0]["jobs"][i];
        assert_eq!(job["conclusion"], "cancelled");
        assert_eq!(job["coverage"], "not-run");
        assert!(job["seconds"].is_null());
        assert!(job["warnings"].as_array().unwrap().is_empty());
    }
    assert_eq!(report["runs"][0]["jobs"][5]["coverage"], "unavailable");
    assert!(report["runs"][0]["jobs"][5]["warnings"]
        .to_string()
        .contains("interrupted"));
    assert_eq!(report["runs"][0]["comparison"]["unmatched"], 2);
    assert_eq!(report["runs"][0]["pending"], 1);
    assert_eq!(
        report["runs"][0]["outcomes"],
        json!({"full":1,"stooped":0,"mixed":0,"not_launched":0,"other":5})
    );
    assert_eq!(
        report["runs"][1]["outcomes"],
        json!({"full":0,"stooped":1,"mixed":0,"not_launched":1,"other":0})
    );
    assert_eq!(report["runs"][0]["conclusion"], "in_progress");
    assert_eq!(report["runs"][0]["github_pr"], 12);
    assert_eq!(report["runs"][0]["ref"], "feature");
    assert_eq!(report["runs"][0]["workflow_id"], 8);
    assert!(!d.0.join("pending-was-fetched").exists());
    assert!(report["runs"][1]["jobs"][0]["commands"][0]["ms"].is_null());
    assert_eq!(report["runs"][1]["jobs"][0]["commands"][0]["lookup_ms"], 8);
    assert_eq!(report["runs"][1]["jobs"][0]["commands"][0]["prior_ms"], 42);
}

#[test]
fn withheld_rerun_shadow_reloads_from_its_own_json() {
    let d = fixture();
    let first_path = d.0.join("first.json");
    let second_path = d.0.join("second.json");
    let input = json!({
        "schema":"stoop.ci.report/1","repo":"example/project","runs":[{
            "id":2,"attempt":2,
            "started":"2024-01-01T00:01:00Z","completed":"2024-01-01T00:02:00Z",
            "plan":{"state":"shadow","jobs":[],"entries":[{
                "job":"test","name":"Test A","key":"job-a","decision":"run",
                "would_skip":true,"reason":"proved",
                "commands":[{"key":"cmd-a","ms":20},{"key":"cmd-b","ms":30}],
                "log":"https://github.com/example/project/actions/runs/1/job/10",
                "reused":["1/1","1/1"]
            }]},
            "jobs":[{"id":10,"attempt":2,"name":"Plan","family":"plan",
                "conclusion":"success","coverage":"untracked","commands":[],"totals":null,
                "started":"2024-01-01T00:01:02Z","completed":"2024-01-01T00:01:04Z"}],
            "warnings":[]
        }]
    });
    fs::write(&first_path, input.to_string()).unwrap();
    let render = |path: &PathBuf| {
        Command::new(env!("CARGO_BIN_EXE_stoop"))
            .args(["report", "ci", "--input"])
            .arg(path)
            .args(["--format", "json"])
            .output()
            .unwrap()
    };
    let first = render(&first_path);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let rendered: Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(rendered["runs"][0]["savings"]["projected_ms"], 0);
    assert_eq!(rendered["runs"][0]["plan"]["state"], "unknown");
    assert!(rendered["runs"][0]["plan"]["unverified_entries"][0]
        .get("reused")
        .is_none());
    fs::write(&second_path, &first.stdout).unwrap();
    let second = render(&second_path);
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let reloaded: Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(reloaded["runs"][0]["savings"]["projected_ms"], 0);
    assert!(reloaded["runs"][0]["plan"]["unverified_entries"][0]
        .get("reused")
        .is_none());
}

fn rerun(jobs: &[Value]) -> (Value, String) {
    let d = fixture();
    let page = json!({"total_count":jobs.len(), "jobs":jobs});
    fs::write(d.0.join("jobs.json"), page.to_string()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_stoop"))
        .args([
            "report",
            "ci",
            "--repo",
            "example/project",
            "--run",
            "103:2",
            "--format",
            "json",
        ])
        .env("PATH", format!("{}:/usr/bin:/bin", d.0.display()))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut report: Value = serde_json::from_slice(&output.stdout).unwrap();
    (
        report["runs"][0].take(),
        fs::read_to_string(d.0.join("fetched")).unwrap(),
    )
}

#[test]
fn rerun_credits_only_jobs_executed_in_this_attempt() {
    let job = |id, name| {
        json!({"id":id,"run_id":103,"run_attempt":2,"name":name,
            "status":"completed","conclusion":"success",
            "started_at":"2024-01-01T00:02:00Z","completed_at":"2024-01-01T00:02:10Z"})
    };
    let mut jobs = [job(302, "Plan"), job(312, "Build"), job(320, "Retry")];
    jobs[1]["labels"] = json!(["nscloud-ubuntu-26.04-amd64-8x16-with-features;job.priority=12"]);
    jobs[1]["runner_name"] = json!("nsc-runner-example");
    jobs[1]["runner_group_name"] = json!("Default");
    jobs[2]["labels"] = json!(["nscloud-ubuntu-24.04-amd64-2x4"]);
    jobs[2]["runner_name"] = json!("nsc-runner-example");
    jobs[2]["runner_group_name"] = json!("Default");
    let (missing, _) = rerun(&jobs);
    assert_eq!(missing["savings"]["planner_ms"], 0);
    assert_eq!(missing["savings"]["unverified"], 1);
    assert_eq!(missing["plan"]["entries"], json!([]));
    assert_eq!(missing["outcomes"]["not_launched"], 0);

    let mut eligible = jobs.to_vec();
    let mut other = job(330, "Other");
    other["conclusion"] = json!("skipped");
    eligible.push(other);
    let (full, _) = rerun(&eligible);
    assert_eq!(full["jobs"].as_array().unwrap().len(), 4);
    assert_eq!(full["savings"]["planner_ms"], 61);
    assert_eq!(full["savings"]["post_launch_ms"], 42);
    assert_eq!(
        full["outcomes"],
        json!({"full":1,"stooped":1,"mixed":0,"not_launched":1,"other":1})
    );
    let cost = &full["savings"]["cost"];
    assert_eq!(cost["rates"], "stoop-rates/2");
    assert_eq!(cost["priced_ms"], 103);
    assert_eq!(cost["usd_micros"], 7);
    assert_eq!(cost["classes"][0]["class"], "namespace-linux-amd64-2x4");
    assert_eq!(cost["classes"][0]["realized_ms"], 61);
    assert_eq!(cost["classes"][1]["class"], "namespace-linux-amd64-8x16");
    assert_eq!(cost["classes"][1]["realized_ms"], 42);
    let build = &full["jobs"][1];
    assert_eq!(build.get("runner_class"), Some(&Value::Null));
    assert_eq!(build["observed_runner_class"], "namespace-linux-amd64-8x16");
    let retry = &full["jobs"][2];
    assert_eq!(retry["runner_class"], "namespace-linux-amd64-2x4");
    assert!(retry.get("observed_runner_class").is_none());
    assert!(!full.to_string().contains("nsc-runner-example"));
    assert!(!full.to_string().contains("job.priority"));
    assert_eq!(
        full["comparison"],
        json!({"matched":3,"unmatched":0,"without_ms":120,"with_ms":17})
    );

    let mut carried = job(331, "Other");
    carried["started_at"] = json!("2024-01-01T00:00:00Z");
    carried["completed_at"] = json!("2024-01-01T00:00:10Z");
    eligible.push(carried);
    let (vetoed, _) = rerun(&eligible);
    assert_eq!(vetoed["copied_jobs"], json!([{"id":331,"name":"Other"}]));
    assert_eq!(vetoed["savings"]["planner_ms"], 0);
    assert_eq!(vetoed["savings"]["unverified"], 1);
    assert_eq!(vetoed["plan"]["entries"], json!([]));

    // A result ending exactly on the boundary, or one missing a clock,
    // can't prove a fresh invocation even if the attempt number matches.
    let mut uncertain = jobs.clone();
    uncertain[0]["started_at"] = json!("2024-01-01T00:01:00Z");
    uncertain[0]["completed_at"] = json!("2024-01-01T00:02:00Z");
    uncertain[1]["completed_at"] = Value::Null;
    let (ambiguous, _) = rerun(&uncertain);
    assert_eq!(ambiguous["savings"]["unverified"], 1);
    assert_eq!(ambiguous["savings"]["realized_ms"], 0);
    assert_eq!(
        ambiguous["outcomes"],
        json!({"full":1,"stooped":0,"mixed":0,"not_launched":0,"other":2})
    );
    assert_eq!(ambiguous["plan"]["entries"], json!([]));
    assert_eq!(ambiguous["comparison"]["matched"], 1);
    assert!(ambiguous["jobs"][0]["seconds"].is_null());
    let build = &ambiguous["jobs"][1];
    assert_eq!(build["totals"]["skipped"], 1);
    assert!(build["totals"]["lookup_ms"].is_null());
    assert!(build["totals"]["saved_ms"].is_null());
    assert!(build["commands"][0]["lookup_ms"].is_null());

    // Failed-only reruns can carry successful work under new IDs and
    // advertise the *new* attempt number on every row.
    for carried in &mut jobs[..2] {
        carried["started_at"] = json!("2024-01-01T00:00:00Z");
        carried["completed_at"] = json!("2024-01-01T00:00:10Z");
    }
    for attempt in [2, 1] {
        jobs[0]["id"] = json!(300 + attempt);
        jobs[1]["id"] = json!(310 + attempt);
        for carried in &mut jobs[..2] {
            carried["run_attempt"] = json!(attempt);
        }
        let (retry, fetched) = rerun(&jobs);
        assert_eq!(fetched, "/repos/example/project/actions/jobs/320/logs\n");
        assert_eq!(retry["jobs"].as_array().unwrap().len(), 1);
        assert_eq!(retry["jobs"][0]["id"], 320);
        assert_eq!(retry["jobs"][0]["seconds"], 10);
        assert_eq!(retry["plan"]["jobs"], json!([]));
        assert_eq!(retry["plan"]["entries"], json!([]));
        assert_eq!(retry["savings"]["realized_ms"], 0);
        assert_eq!(
            retry["outcomes"],
            json!({"full":1,"stooped":0,"mixed":0,"not_launched":0,"other":0})
        );
        assert_eq!(
            retry["comparison"],
            json!({"matched":1,"unmatched":0,"without_ms":17,"with_ms":17})
        );
        assert!(retry["warnings"].to_string().contains("2 jobs"));
    }
}

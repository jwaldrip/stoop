#![cfg(unix)]
use serde_json::Value;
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
2024-01-01T00:00:00.0000004Z stoop: ci-plan-v1 {"what_if":false,"entry":{"job":"other","name":"Other","key":"job-124","decision":"skip","would_skip":true,"reason":"proved","log":"https://github.com/example/project/actions/runs/101/job/201"}}
EOF
    ;;
  '/repos/example/project/contents/.github/workflows/check.yml?ref=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')
    printf 'name: Checks\non: push\njobs:\n  build:\n    name: Build\n    runs-on: ubuntu-latest\n    steps: []\n  report:\n    name: Report\n    runs-on: ubuntu-latest\n    steps: []\n  other:\n    needs: build\n    runs-on: ubuntu-latest\n    steps: []\n' ;;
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
    assert_eq!(report["runs"][0]["pending"], 1);
    assert_eq!(report["runs"][0]["conclusion"], "in_progress");
    assert_eq!(report["runs"][0]["github_pr"], 12);
    assert_eq!(report["runs"][0]["ref"], "feature");
    assert_eq!(report["runs"][0]["workflow_id"], 8);
    assert!(!d.0.join("pending-was-fetched").exists());
    assert!(report["runs"][1]["jobs"][0]["commands"][0]["ms"].is_null());
    assert_eq!(report["runs"][1]["jobs"][0]["commands"][0]["lookup_ms"], 8);
    assert_eq!(report["runs"][1]["jobs"][0]["commands"][0]["prior_ms"], 42);
}

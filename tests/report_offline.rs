use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "stoop-offline-report-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn embedded_evidence_remains_json_and_cannot_close_the_script() {
    let dir = Scratch::new();
    let report = json!({
        "schema":"stoop.ci.report/1", "repo":"org/project",
        "runs":[{"id":42, "attempt":1, "event":"push", "workflow":"CI", "sha":"a".repeat(40),
            "warnings":[], "plan":{"state":"unknown", "entries":[], "warnings":[]},
            "jobs":[{"id":11,"name":"</div></ScRiPt><img src=x> &amp; __STOOP_DATA__\u{2028}","commands":[]}]}]
    });
    fs::write(dir.0.join("data.json"), report.to_string()).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_stoop"));
    cmd.current_dir(&dir.0)
        .env_remove("GH_TOKEN")
        .env_remove("GITHUB_TOKEN")
        .args([
            "report",
            "ci",
            "--input",
            "data.json",
            "--output",
            "report.html",
        ]);
    let result = cmd.output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let text = fs::read_to_string(dir.0.join("report.html")).unwrap();
    // The tab icon travels in the file: a PNG whose header says 32 by 32, as long as the asset itself.
    let icon = text
        .split_once(
            "<link rel=\"icon\" type=\"image/png\" sizes=\"32x32\" href=\"data:image/png;base64,",
        )
        .unwrap()
        .1
        .split_once("\">")
        .unwrap()
        .0;
    assert!(icon.starts_with("iVBORw0KGgoAAAANSUhEUgAAACAAAAAg"));
    assert_eq!(
        icon.len(),
        include_bytes!("../assets/favicon-32.png").len().div_ceil(3) * 4
    );
    assert!(!text.contains("</ScRiPt>"));
    let data = text
        .split_once("id=\"stoop-data\"")
        .unwrap()
        .1
        .split_once('>')
        .unwrap()
        .1;
    let body = data.split_once("</div>").unwrap().0;
    let result: Value = serde_json::from_str(body).unwrap();
    assert_eq!(result["runs"][0]["jobs"], report["runs"][0]["jobs"]);
    assert_eq!(result["runs"][0]["savings"]["realized_ms"], 0);
    assert_eq!(result["runs"][0]["plan"]["jobs"], json!([]));
    fs::write(dir.0.join("report.html"), "user copy").unwrap();
    assert!(!cmd.output().unwrap().status.success());
    assert_eq!(
        fs::read_to_string(dir.0.join("report.html")).unwrap(),
        "user copy"
    );
}

#[test]
fn offline_recomputes_savings_and_rejects_malformed_receipts() {
    let dir = Scratch::new();
    let mut data = json!({
        "schema":"stoop.ci.report/1","repo":"example/project","runs":[{
            "id":2,"attempt":1,"warnings":[],"savings":{"realized_ms":9999},
            "plan":{"state":"active","jobs":[10],"warnings":[],"entries":[{
                "job":"test","name":"Test A","key":"job-a","decision":"skip","would_skip":true,
                "log":"https://github.com/example/project/actions/runs/1/job/10",
                "commands":[{"key":"cmd-a","ms":42}]}]},
            "jobs":[{"id":10,"name":"Plan","family":"plan","conclusion":"success","coverage":"untracked","commands":[]}]
        }]
    });
    let run = |input: &Value| {
        fs::write(dir.0.join("data.json"), input.to_string()).unwrap();
        Command::new(env!("CARGO_BIN_EXE_stoop"))
            .current_dir(&dir.0)
            .args(["report", "ci", "--input", "data.json", "--format", "json"])
            .output()
            .unwrap()
    };
    let out = run(&data);
    assert!(out.status.success());
    let value: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["runs"][0]["savings"]["realized_ms"], 42);
    data["runs"][0]["plan"]["entries"][0]["commands"][0]["ms"] = json!(-1);
    assert!(!run(&data).status.success());
}
#[test]
fn offline_command_work_excludes_wrapper_and_rejects_invalid_pairs() {
    let dir = Scratch::new();
    let mut data = json!({
        "schema":"stoop.ci.report/1","repo":"example/project","runs":[{
            "id":2,"attempt":1,"warnings":[],"visibility":"private",
            "plan":{"state":"active","jobs":[10],"warnings":[],"entries":[{
                "job":"omitted","name":"Omitted","key":"job-omitted","decision":"skip","would_skip":true,
                "log":"https://github.com/example/project/actions/runs/1/job/10",
                "commands":[{"key":"omitted","ms":5000}],"runner_class":"github-linux-x64"}]},
            "jobs":[
                {"id":10,"name":"Plan","family":"plan","conclusion":"success","coverage":"untracked","commands":[]},
                {"id":11,"name":"CI","family":"ci","conclusion":"success","coverage":"complete",
                 "runner_class":"github-linux-x64","totals":{"commands":5,"skipped":2,"exited_early":2,"saved_ms":999999},
                 "commands":[
                    {"key":"run","decision":"run","without_ms":120,"with_ms":120},
                    {"key":"skip","decision":"skip","without_ms":60000,"with_ms":0},
                    {"key":"early","decision":"early","without_ms":180000,"with_ms":110000},
                    {"key":"long","decision":"early","without_ms":65000,"with_ms":65000},
                    {"key":"unknown","decision":"skip"}
                 ]}
            ]
        }]
    });
    let run = |input: &Value| {
        fs::write(dir.0.join("data.json"), input.to_string()).unwrap();
        Command::new(env!("CARGO_BIN_EXE_stoop"))
            .current_dir(&dir.0)
            .args(["report", "ci", "--input", "data.json", "--format", "json"])
            .output()
            .unwrap()
    };
    let out = run(&data);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: Value = serde_json::from_slice(&out.stdout).unwrap();
    let result = &value["runs"][0];
    assert_eq!(
        result["comparison"],
        json!({"without_ms":310120,"with_ms":175120,"matched":5,"unmatched":1})
    );
    assert_eq!(result["savings"]["post_launch_ms"], 130000);
    assert_eq!(result["savings"]["realized_ms"], 135000);
    assert_eq!(result["savings"]["unknown"], 1);
    assert_eq!(
        result["outcomes"],
        json!({"full":0,"stooped":0,"mixed":1,"not_launched":1,"other":1})
    );
    let cost = &result["savings"]["cost"];
    // The old planner stored a platform alias. Only the actual launched
    // job has runner evidence here, even when both class strings match.
    assert_eq!(cost["rates"], "stoop-rates/2");
    assert_eq!(cost["priced_ms"], 130000);
    assert_eq!(cost["unpriced_ms"], 5000);
    assert_eq!(cost["usd_micros"], 13000);
    assert_eq!(
        cost["priced_ms"].as_u64().unwrap() + cost["unpriced_ms"].as_u64().unwrap(),
        135000
    );
    data["runs"][0]["jobs"][1]["totals"]["saved_ms"] = json!(0);
    let again: Value = serde_json::from_slice(&run(&data).stdout).unwrap();
    assert_eq!(again["runs"][0]["savings"], result["savings"]);
    for (decision, full, work) in [("run", 5, 6), ("skip", 5, 1), ("early", 5, 6)] {
        data["runs"][0]["jobs"][1]["commands"][0] =
            json!({"key":"run","decision":decision,"without_ms":full,"with_ms":work});
        assert!(!run(&data).status.success());
    }
}

#[test]
fn offline_legacy_durations_require_unambiguous_command_evidence() {
    let dir = Scratch::new();
    let data = json!({
        "schema":"stoop.ci.report/1","repo":"example/project","runs":[{
            "id":2,"attempt":1,"warnings":[],
            "plan":{"state":"unknown","jobs":[],"entries":[],"warnings":[]},
            "jobs":[{"id":11,"name":"CI","conclusion":"success","coverage":"complete",
                "totals":{"commands":5,"saved_ms":9000},
                "commands":[
                    {"key":"measured","decision":"run","ms":100,"source":"measured"},
                    {"key":"derived","decision":"run","ms":200,"source":"derived"},
                    {"key":"prior","decision":"skip","prior_ms":300},
                    {"key":"ambiguous","decision":"run","ms":400,"source":"unknown"},
                    {"key":"early","decision":"early","ms":500,"prior_ms":600,"source":"measured"}
                ]}]
        }]
    });
    fs::write(dir.0.join("data.json"), data.to_string()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_stoop"))
        .current_dir(&dir.0)
        .args(["report", "ci", "--input", "data.json", "--format", "json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let result: Value = serde_json::from_slice(&out.stdout).unwrap();
    let run = &result["runs"][0];
    assert_eq!(
        run["comparison"],
        json!({"without_ms":600,"with_ms":300,"matched":3,"unmatched":2})
    );
    assert_eq!(run["savings"]["realized_ms"], 300);
    assert_eq!(run["savings"]["unknown"], 2);
    assert_eq!(run["jobs"][0]["commands"][2]["with_ms"], 0);
}

#[test]
fn invalid_evidence_never_produces_an_empty_success_report() {
    let dir = Scratch::new();
    for data in [
        "{}",
        "{\"schema\":\"stoop.ci.report/1\",\"repo\":\"a/b\",\"runs\":[]}",
        "not json",
    ] {
        fs::write(dir.0.join("data.json"), data).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_stoop"))
            .current_dir(&dir.0)
            .args([
                "report",
                "ci",
                "--input",
                "data.json",
                "--output",
                "report.html",
            ])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(!dir.0.join("report.html").exists());
    }
}

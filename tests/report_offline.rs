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
    assert!(!text.contains("</ScRiPt>"));
    let data = text
        .split_once("id=\"stoop-data\"")
        .unwrap()
        .1
        .split_once('>')
        .unwrap()
        .1;
    let body = data.split_once("</div>").unwrap().0;
    assert_eq!(serde_json::from_str::<Value>(body).unwrap(), report);
    fs::write(dir.0.join("report.html"), "user copy").unwrap();
    assert!(!cmd.output().unwrap().status.success());
    assert_eq!(
        fs::read_to_string(dir.0.join("report.html")).unwrap(),
        "user copy"
    );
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

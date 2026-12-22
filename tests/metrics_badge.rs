mod support;

use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Workspace(PathBuf);
impl Workspace {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "stoop-badge-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(path.join(".git")).unwrap();
        Self(path)
    }
    fn command(&self) -> Command {
        let mut command = support::stoop();
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .current_dir(&self.0);
        command
    }
    fn run(&self, args: &[&str]) -> Output {
        self.command().args(args).output().unwrap()
    }
    fn day(&self) -> String {
        let output = self.run(&["stats", "--json"]);
        assert!(output.status.success());
        let stats: Value = serde_json::from_slice(&output.stdout).unwrap();
        stats["windows"][0]["to"].as_str().unwrap().to_owned()
    }
    fn seed(&self, store: &str, checks: u64, saved: u64, overhead: u64) {
        let path = self.0.join(store).join("metrics/v1/days.json");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let counters = json!({"checks":checks,"skipped":checks,"skipped_unknown":0,"saved_ms":saved,"overhead_ms":overhead,"largest_saved_ms":saved,"longest_unchanged_s":0,"inputs_checked":0});
        let days = json!({"v":1,"days":{self.day():counters}});
        fs::write(path, serde_json::to_vec(&days).unwrap()).unwrap();
    }
    fn badge(&self) -> String {
        fs::read_to_string(self.0.join("badge.svg")).unwrap()
    }
}
impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn success(output: &Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
fn contains_forbidden_svg(svg: &str) -> bool {
    let lower = svg.to_ascii_lowercase();
    ["href", "<script", "@font-face", "url("]
        .iter()
        .any(|forbidden| lower.contains(forbidden))
}

fn safe_svg(svg: &str) {
    assert!(!contains_forbidden_svg(svg));
}

#[test]
fn svg_guard_rejects_active_content() {
    for forbidden in ["HREF", "<script", "@font-face", "url("] {
        assert!(contains_forbidden_svg(forbidden));
    }
    assert!(!contains_forbidden_svg("<svg><text>stoop</text></svg>"));
}

#[test]
fn local_badge_uses_empty_and_thirty_day_stats_with_reporting_off() {
    let w = Workspace::new();
    let output = w
        .command()
        .env("STOOP_REPORT", "off")
        .args(["badge", "--svg", "badge.svg"])
        .output()
        .unwrap();
    success(&output);
    let empty = w.badge();
    assert!(empty.contains("stoop local"));
    assert!(empty.contains("no checks yet"));
    safe_svg(&empty);

    w.seed(".stoop", 2, 90_000, 20_000);
    success(&w.run(&["badge", "--svg", "badge.svg"]));
    let saved = w.badge();
    assert!(saved.contains("1m saved, 30d"));
    assert!(saved.contains("#1f7a4d"));
    safe_svg(&saved);

    w.seed(".stoop", 2, 90_000, 100_000);
    success(&w.run(&["badge", "--svg", "badge.svg"]));
    let negative = w.badge();
    assert!(negative.contains("no net saving, 30d"));
    assert!(negative.contains("#4b5868"));
    safe_svg(&negative);
}

#[test]
fn selected_store_is_used_and_corrupt_stats_do_not_overwrite_output() {
    let w = Workspace::new();
    w.seed("custom", 1, 3_660_000, 0);
    success(&w.run(&["badge", "--svg", "badge.svg", "--store", "custom"]));
    assert!(w.badge().contains("1h, 1m saved, 30d"));
    let output = w
        .command()
        .env("STOOP_STORE", "custom")
        .args(["badge", "--svg", "badge.svg"])
        .output()
        .unwrap();
    success(&output);
    assert!(w.badge().contains("1h, 1m saved, 30d"));
    fs::write(w.0.join("custom/metrics/v1/days.json"), b"bad json").unwrap();
    fs::write(w.0.join("badge.svg"), b"keep").unwrap();
    let output = w.run(&["badge", "--svg", "badge.svg", "--store", "custom"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(w.badge(), "keep");
}

#[test]
fn badge_rejects_incomplete_or_duplicate_options() {
    let w = Workspace::new();
    for args in [
        &["badge"][..],
        &["badge", "--svg"][..],
        &["badge", "--store"][..],
        &["badge", "--svg", "--store"][..],
        &["badge", "--svg", "one", "--svg", "two"][..],
        &["badge", "--unknown"][..],
    ] {
        assert_eq!(w.run(args).status.code(), Some(2), "{args:?}");
    }
    assert!(!w.0.join("one").exists());
}

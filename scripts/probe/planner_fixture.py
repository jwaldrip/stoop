#!/usr/bin/env python3
"""Adapt the existing real-record planner fixture to select the overlay observer."""
from pathlib import Path

root = Path(__file__).resolve().parents[2]
source = (root / 'tests/jobs_e2e.rs').read_text()
start = source.index('fn plan_recorded_step_with_runner(')
end = source.index('\n#[test]\n', start)
original = source[start:end]
overlay = original.replace('fn plan_recorded_step_with_runner(',
                           'fn plan_recorded_overlay_with_runner(', 1)
old = 'let mut command = w.command(script, "1");'
new = 'let mut command = w.command_with_options(script, "1", &["--observer", "overlay"]);'
if overlay.count(old) != 1:
    raise SystemExit('planner recording fixture changed; refusing to guess its injection point')
overlay = overlay.replace(old, new, 1)
old = '    let records = w.records();\n'
new = '''    let records = w.records();
    let mut found_overlay = false;
    for entry in fs::read_dir(w.root.join(".stoop/proofs")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|ext| ext != "json") { continue; }
        let file: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        for proof in file["proofs"].as_array().unwrap() {
            if proof["provenance"]["tracer"] == "overlay-nfs" {
                assert!(proof["view"].is_string(), "overlay proof lacks view: {proof}");
                println!("PLANNER_OVERLAY_PROOF {}", proof["provenance"]);
                found_overlay = true;
            }
        }
    }
    assert!(found_overlay, "fixture did not create an overlay proof");
'''
if overlay.count(old) != 1:
    raise SystemExit('planner record inspection point changed')
overlay = overlay.replace(old, new, 1)
test = r'''
#[test]
fn probe_planner_ptrace_and_overlay() {
    let control = plan_recorded_step_with_runner(
        "probe-plan-ptrace", "cat a.txt\n", &[("a.txt", "a\n")], "github-hosted", "true");
    println!("PLANNER_PTRACE_RESULT {control}");
    assert_eq!(control["jobs"][0]["code"], "proved", "{control}");
    assert_eq!(control["jobs"][0]["decision"], "skip", "{control}");
    let overlay = plan_recorded_overlay_with_runner(
        "probe-plan-overlay", "cat a.txt\n", &[("a.txt", "a\n")], "github-hosted", "true");
    println!("PLANNER_OVERLAY_RESULT {overlay}");
    assert_eq!(overlay["jobs"][0]["code"], "proof-platform", "{overlay}");
    assert!(overlay["jobs"][0]["detail"].as_str().unwrap_or("")
        .contains("unsupported platform or tracer"), "{overlay}");
}
'''
(root / 'tests/probe_planner.rs').write_text(source + '\n' + overlay + '\n' + test)

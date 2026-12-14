mod support;

use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicU64, Ordering};

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/gha-lint");
const RULES: [&str; 11] = [
    "G1", "G2", "G3", "G4", "G5", "G6", "G7", "G8", "G9", "G10", "G11",
];
static NEXT: AtomicU64 = AtomicU64::new(0);

struct Repo(PathBuf);
impl Repo {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "stoop-gha-lint-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(root.join(".github/workflows")).unwrap();
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(root.join("scripts")).unwrap();
        for path in [
            ".github/stoop.toml",
            ".github/workflows/check.yml",
            "package.json",
        ] {
            let text = fs::read_to_string(Path::new(FIXTURE).join(path)).unwrap();
            fs::write(root.join(path), text.replace("\r\n", "\n")).unwrap();
        }
        fs::write(
            root.join("event.json"),
            r#"{"repository":{"default_branch":"main"}}"#,
        )
        .unwrap();
        Self(root)
    }
    fn write(&self, path: &str, text: &str) {
        let path = self.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    fn replace(&self, path: &str, from: &str, to: &str) {
        let text = fs::read_to_string(self.0.join(path)).unwrap();
        assert_eq!(
            text.matches(from).count(),
            1,
            "fixture needs exactly one occurrence of {from:?} in {path}"
        );
        self.write(path, &text.replacen(from, to, 1));
    }
    fn lint(&self, args: &[&str]) -> Output {
        support::stoop()
            .current_dir(&self.0)
            .env("GITHUB_EVENT_PATH", self.0.join("event.json"))
            .env("STOOP_REPORT", "off")
            .args(["gha", "lint"])
            .args(args)
            .output()
            .unwrap()
    }
    fn json(&self) -> (i32, Value) {
        let output = self.lint(&["--format", "json"]);
        let code = output.status.code().unwrap();
        assert!(
            code == 0 || code == 1,
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        (code, serde_json::from_slice(&output.stdout).unwrap())
    }
}
impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Deserialize)]
struct Case {
    rule: String,
    path: String,
    from: String,
    to: String,
    extra_from: Option<String>,
    extra_to: Option<String>,
}
fn ids(report: &Value) -> Vec<&str> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule"].as_str().unwrap())
        .collect()
}

#[test]
fn fixture_registry_exercises_every_rule_in_the_real_cli() {
    let cases: Vec<Case> =
        serde_json::from_str(&fs::read_to_string(Path::new(FIXTURE).join("cases.json")).unwrap())
            .unwrap();
    let actual: BTreeSet<_> = cases.iter().map(|c| c.rule.as_str()).collect();
    assert_eq!(
        cases.len(),
        RULES.len(),
        "each rule needs exactly one registered mutation"
    );
    assert_eq!(
        actual,
        RULES.into_iter().collect(),
        "a rule lost its mutation fixture"
    );
    for case in cases {
        let repo = Repo::new();
        let (status, baseline) = repo.json();
        assert_eq!(status, 0, "baseline for {}: {baseline}", case.rule);
        repo.replace(&case.path, &case.from, &case.to);
        if let (Some(from), Some(to)) = (&case.extra_from, &case.extra_to) {
            repo.replace(&case.path, from, to);
        }
        let (status, report) = repo.json();
        assert_eq!(status, 1, "{}: {report}", case.rule);
        assert_eq!(
            ids(&report),
            [case.rule.as_str()],
            "{}: {report}",
            case.rule
        );
        assert_eq!(report["findings"][0]["path"], case.path);
        assert!(report["findings"][0]["line"].as_u64().unwrap() > 0);
    }
}

#[test]
fn text_json_usage_and_invalid_config_have_distinct_statuses() {
    let repo = Repo::new();
    let clean = repo.lint(&[]);
    assert_eq!(clean.status.code(), Some(0));
    assert!(clean.stdout.is_empty());
    let (status, report) = repo.json();
    assert_eq!(status, 0);
    assert_eq!(report["schema"], "stoop.gha.lint/1");
    assert_eq!(report["findings"], serde_json::json!([]));
    repo.replace(
        ".github/workflows/check.yml",
        "id-token: write",
        "id-token: read",
    );
    let output = repo.lint(&[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8(output.stdout)
        .unwrap()
        .starts_with(".github/workflows/check.yml:9: G6: "));
    for args in [
        &["--format", "xml"][..],
        &["--config"][..],
        &["--nonsense"][..],
        &["--format", "json", "--format", "text"][..],
    ] {
        assert_eq!(repo.lint(args).status.code(), Some(2));
    }
    repo.replace(".github/stoop.toml", "version = 1", "version = 2");
    assert_eq!(repo.lint(&[]).status.code(), Some(2));
}

#[test]
fn annotations_follow_marked_lines_and_reject_orphans() {
    let repo = Repo::new();
    repo.replace(".github/workflows/check.yml", "      - run: stoop run -- cargo check", "      - run: |\n          # stoop: --ignore -- lib/generated.rs is generated\n          stoop run --ignore lib/generated.rs -- cargo check");
    assert_eq!(repo.json().0, 0);
    repo.replace(
        ".github/workflows/check.yml",
        "# stoop: --ignore -- lib/generated.rs is generated",
        "# ordinary comment",
    );
    let (code, report) = repo.json();
    assert_eq!(code, 1, "{report}");
    assert_eq!(ids(&report), ["G3"]);
    assert_eq!(report["findings"][0]["line"], 19);
    repo.replace(
        ".github/workflows/check.yml",
        "# ordinary comment",
        "# stoop: --restore -- lib/output.bin is an output",
    );
    let (_, report) = repo.json();
    assert_eq!(ids(&report), ["G3", "G3"]);
    assert_eq!(report["findings"][0]["line"], 18);
}

#[test]
fn reusable_callers_must_pass_permissions_and_can_record() {
    let repo = Repo::new();
    let callee = fs::read_to_string(repo.0.join(".github/workflows/check.yml"))
        .unwrap()
        .replace(
            "  push:\n    branches: [main]\n  pull_request:",
            "  workflow_call:",
        );
    repo.write(".github/workflows/reusable.yml", &callee);
    repo.write(".github/workflows/check.yml", "name: Caller\non:\n  push:\n    branches: [main]\n  pull_request:\npermissions:\n  id-token: write\njobs:\n  call:\n    uses: ./.github/workflows/reusable.yml\n");
    assert_eq!(repo.json().0, 0);
    repo.replace(
        ".github/workflows/check.yml",
        "id-token: write",
        "id-token: read",
    );
    let (_, report) = repo.json();
    assert_eq!(ids(&report), ["G6"], "{report}");
    assert_eq!(report["findings"][0]["path"], ".github/workflows/check.yml");
}

#[test]
fn declared_twins_supply_a_recording_scope() {
    let repo = Repo::new();
    let original = fs::read_to_string(repo.0.join(".github/workflows/check.yml")).unwrap();
    let pr = original.replace("  push:\n    branches: [main]\n", "");
    repo.write(".github/workflows/check.yml", &pr);
    let (_, report) = repo.json();
    assert_eq!(ids(&report), ["G9"], "{report}");
    let record = original.replace("  pull_request:\n", "");
    repo.write(".github/workflows/record.yml", &record);
    repo.replace(
        ".github/stoop.toml",
        "twins = []",
        "twins = [[\"check.yml/checks\", \"record.yml/checks\"]]",
    );
    let (status, report) = repo.json();
    assert_eq!(status, 0, "{report}");
}

#[test]
fn guards_cannot_be_escaped_by_shell_or_scope() {
    for unsafe_command in [
        "stoop run -- cargo test || true",
        "stoop run -- cargo test | tee output",
        "stoop run -- cargo test; echo ok",
        "echo $(stoop run -- cargo test)",
        "stoop run -- cargo test \\",
        "stoop run -- cargo test $HOME",
    ] {
        let repo = Repo::new();
        repo.replace(
            ".github/workflows/check.yml",
            "stoop run -- cargo test",
            unsafe_command,
        );
        let (_, report) = repo.json();
        assert!(ids(&report).contains(&"G7"), "{unsafe_command}: {report}");
    }
    for shell in [
        "bash {0}",
        "sh -e {0}",
        "bash -en {0}",
        "bash -c true -e {0}",
    ] {
        let repo = Repo::new();
        repo.replace(
            ".github/workflows/check.yml",
            "      - run: stoop run -- cargo test",
            &format!("      - shell: {shell}\n        run: stoop run -- cargo test"),
        );
        let (_, report) = repo.json();
        assert!(ids(&report).contains(&"G7"), "{shell}: {report}");
    }
}

#[test]
fn setup_flags_and_annotations_are_enforced() {
    for replacement in [
        "jwaldrip/stoop@main",
        "jwaldrip/stoop@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    ] {
        let repo = Repo::new();
        repo.replace(
            ".github/workflows/check.yml",
            "jwaldrip/stoop@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            replacement,
        );
        assert!(ids(&repo.json().1).contains(&"G1"));
    }
    for (flag, description) in [
        ("--allow-network", "--allow-network"),
        ("--probe 'git status'", "--probe"),
        ("--ignore build/output.bin", "--ignore"),
        ("--ignore-env CACHE_ID", "--ignore-env"),
        ("--max-age 2d", "--max-age"),
        ("--restore build/output.bin", "--restore"),
    ] {
        let repo = Repo::new();
        let old = "      - run: stoop run -- cargo check";
        let command = format!("      # stoop: {description} -- scripts/check.sh uses this input\n      - run: stoop run {flag} -- cargo check");
        repo.replace(".github/workflows/check.yml", old, &command);
        let (status, report) = repo.json();
        assert_eq!(status, 0, "{flag}: {report}");
    }
    for flag in ["--enable-ci-env", "--env GITHUB_SHA"] {
        let repo = Repo::new();
        repo.replace(
            ".github/workflows/check.yml",
            "stoop run -- cargo check",
            &format!("stoop run {flag} -- cargo check"),
        );
        let (status, report) = repo.json();
        assert_eq!(status, 0, "{flag}: {report}");
    }
    for command in [
        "stoop run --enable-ci-env cargo check",
        "stoop run --env -- cargo check",
        "stoop run --sync git -- cargo check",
        "stoop sh script.sh",
        "stoop run --probe git-status -- cargo check",
        "stoop run -- cargo test {changed}",
        "stoop run --no-record -- cargo check",
    ] {
        let repo = Repo::new();
        repo.replace(
            ".github/workflows/check.yml",
            "stoop run -- cargo check",
            command,
        );
        assert!(ids(&repo.json().1).contains(&"G2"), "{command}");
    }
    let repo = Repo::new();
    repo.replace(".github/workflows/check.yml", "      - run: stoop run -- cargo check", "      # stoop: --probe -- scripts/check.sh fact\n      - name: Nothing uses this annotation\n        run: echo example");
    let (_, report) = repo.json();
    assert!(ids(&report).contains(&"G3"), "{report}");
}

#[test]
fn permissions_triggers_cache_and_exemptions_fail_closed() {
    for event in ["pull_request_target", "workflow_run", "issue_comment"] {
        let repo = Repo::new();
        repo.replace(
            ".github/workflows/check.yml",
            "  pull_request:",
            &format!("  {event}:"),
        );
        assert!(ids(&repo.json().1).contains(&"G6"), "{event}");
    }
    let repo = Repo::new();
    repo.replace(
        ".github/workflows/check.yml",
        "  id-token: write",
        "  id-token: write\n  contents: write",
    );
    assert!(ids(&repo.json().1).contains(&"G6"));
    let repo = Repo::new();
    repo.replace(
        ".github/workflows/check.yml",
        "  pull_request:",
        "  merge_group:",
    );
    assert_eq!(repo.json().0, 0);
    let repo = Repo::new();
    repo.replace(".github/workflows/check.yml", "      - run: stoop run -- cargo check", "      - uses: actions/cache@v4\n        with:\n          path: /tmp/stoop-store\n          key: stoop-example");
    assert!(ids(&repo.json().1).contains(&"G5"));
    let repo = Repo::new();
    repo.replace(
        ".github/workflows/check.yml",
        "  # stoop: exempt -- This job summarizes results.\n",
        "",
    );
    repo.replace(
        ".github/stoop.toml",
        "pending = []",
        "pending = [\"check.yml/summary\"]",
    );
    assert_eq!(repo.json().0, 0);
}

#[test]
fn permitted_prefixes_and_configured_script_inputs_work() {
    let repo = Repo::new();
    repo.replace(
        ".github/workflows/check.yml",
        "      - run: stoop run -- cargo test",
        "      - shell: ci-sandbox --docker bash -e {0}\n        run: stoop run -- cargo test",
    );
    assert_eq!(repo.json().0, 0);
    let repo = Repo::new();
    repo.replace(".github/workflows/check.yml", "      - run: stoop run -- cargo check", "      - uses: example/runner@v1\n        with:\n          script: stoop run -- cargo check");
    let (status, report) = repo.json();
    assert_eq!(status, 0, "{report}");
    repo.replace(
        ".github/workflows/check.yml",
        "script: stoop run -- cargo check",
        "command: stoop run -- cargo check",
    );
    assert!(ids(&repo.json().1).contains(&"G5"));
}

#[test]
fn different_yaml_line_breaks_are_findings_in_workflows_and_actions() {
    for separator in ["\r", "\u{85}", "\u{2028}", "\u{2029}"] {
        let repo = Repo::new();
        repo.replace(
            ".github/workflows/check.yml",
            "name: Example checks",
            &format!("name: Example checks # note{separator}hidden"),
        );
        let (_, report) = repo.json();
        assert!(ids(&report).contains(&"G8"), "{separator:?}: {report}");
        let repo = Repo::new();
        repo.write(
            ".github/actions/local/action.yml",
            &format!(
                "name: Local\nruns:\n  using: composite\n  steps: []\n# note{separator}hidden\n"
            ),
        );
        let (_, report) = repo.json();
        assert!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["rule"] == "G8" && f["path"] == ".github/actions/local/action.yml"),
            "{separator:?}: {report}"
        );
    }
}

#[test]
fn restore_rejects_each_unsafe_context() {
    for (old, new) in [
        (
            "    runs-on: ubuntu-latest",
            "    environment: deploy\n    runs-on: ubuntu-latest",
        ),
        ("    runs-on: ubuntu-latest", "    runs-on: macos-latest"),
        ("    runs-on: ubuntu-latest", "    runs-on: windows-latest"),
        (
            "    runs-on: ubuntu-latest",
            "    runs-on: ubuntu-latest\n    env:\n      TOKEN: ${{ secrets.TOKEN }}",
        ),
    ] {
        let repo = Repo::new();
        repo.replace(
            ".github/workflows/check.yml",
            &format!("  checks:\n{old}"),
            &format!("  checks:\n{new}"),
        );
        repo.replace(".github/workflows/check.yml", "      - run: stoop run -- cargo check", "      # stoop: --restore -- build/output.bin is the output\n      - run: stoop run --restore build/output.bin -- cargo check");
        let (_, report) = repo.json();
        assert!(ids(&report).contains(&"G11"), "{new}: {report}");
    }
    for (flag, annotation) in [
        ("--allow-network", "--allow-network"),
        ("--probe 'git status'", "--probe"),
    ] {
        let repo = Repo::new();
        repo.replace(".github/workflows/check.yml", "      - run: stoop run -- cargo check", &format!("      # stoop: --restore -- build/output.bin is the output\n      # stoop: {annotation} -- scripts/check.sh supplies the input\n      - run: stoop run --restore build/output.bin {flag} -- cargo check"));
        let (_, report) = repo.json();
        assert!(ids(&report).contains(&"G11"), "{flag}: {report}");
    }
}

#[test]
fn recording_scope_respects_job_event_and_branch_filters() {
    let repo = Repo::new();
    repo.replace(
        ".github/workflows/check.yml",
        "  checks:\n",
        "  checks:\n    if: github.event_name == 'pull_request'\n",
    );
    assert_eq!(ids(&repo.json().1), ["G9"]);

    let repo = Repo::new();
    repo.replace(
        ".github/workflows/check.yml",
        "  checks:\n",
        "  checks:\n    if: needs.prepare.outputs.changed\n",
    );
    assert_eq!(ids(&repo.json().1), ["G9"]);

    let repo = Repo::new();
    repo.replace(
        ".github/workflows/check.yml",
        "  checks:\n",
        "  checks:\n    if: github.event_name != 'pull_request'\n",
    );
    assert_eq!(repo.json().0, 0);

    let repo = Repo::new();
    repo.replace(
        ".github/workflows/check.yml",
        "branches: [main]",
        "branches: ['*', '!main']",
    );
    assert_eq!(ids(&repo.json().1), ["G9"]);

    let repo = Repo::new();
    repo.replace(
        ".github/workflows/check.yml",
        "  push:\n    branches: [main]",
        "  workflow_dispatch:",
    );
    repo.replace(
        ".github/workflows/check.yml",
        "  checks:\n",
        "  checks:\n    if: github.event_name == 'push'\n",
    );
    assert_eq!(ids(&repo.json().1), ["G9"]);
}

#[test]
fn duplicate_keys_and_unknown_configuration_are_errors() {
    let repo = Repo::new();
    repo.replace(
        ".github/workflows/check.yml",
        "  id-token: write",
        "  id-token: write\n  id-token: read",
    );
    let output = repo.lint(&[]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("duplicated key in mapping"));

    let repo = Repo::new();
    repo.replace(
        ".github/stoop.toml",
        "version = 1",
        "version = 1\nunknown = true",
    );
    assert_eq!(repo.lint(&[]).status.code(), Some(2));
}

#[test]
fn repeated_flags_need_distinct_matching_annotations() {
    let repo = Repo::new();
    repo.replace(
        ".github/workflows/check.yml",
        "      - run: stoop run -- cargo check",
        "      # stoop: --ignore one.rs -- scripts/check.sh uses this input\n      - run: stoop run --ignore one.rs --ignore two.rs -- cargo check",
    );
    let (_, report) = repo.json();
    assert_eq!(ids(&report), ["G3"], "{report}");
    repo.replace(
        ".github/workflows/check.yml",
        "      - run: stoop run --ignore one.rs",
        "      # stoop: --ignore two.rs -- scripts/check.sh uses this input\n      - run: stoop run --ignore one.rs",
    );
    assert_eq!(repo.json().0, 0);
}

#[test]
fn callers_with_non_utf8_bytes_are_scanned() {
    let repo = Repo::new();
    fs::write(
        repo.0.join("scripts/data.bin"),
        b"\xff\xfe\nstoop run -- cargo test\n",
    )
    .unwrap();
    let (_, report) = repo.json();
    assert_eq!(ids(&report), ["G10"], "{report}");
    assert_eq!(report["findings"][0]["line"], 2);
}

#[test]
fn shell_assignments_cannot_bypass_stoop_environment_policy() {
    for command in [
        "      - run: STOOP_OFF=1 stoop run -- cargo check",
        "      - run: |\n          export STOOP_OFF=1\n          stoop run -- cargo check",
    ] {
        let repo = Repo::new();
        repo.replace(
            ".github/workflows/check.yml",
            "      - run: stoop run -- cargo check",
            command,
        );
        let (_, report) = repo.json();
        assert!(ids(&report).contains(&"G5"), "{command}: {report}");
    }
}

#[test]
fn crlf_workflows_are_accepted() {
    let repo = Repo::new();
    let path = ".github/workflows/check.yml";
    let text = fs::read_to_string(repo.0.join(path))
        .unwrap()
        .replace('\n', "\r\n");
    repo.write(path, &text);
    let (status, report) = repo.json();
    assert_eq!(status, 0, "{report}");
}

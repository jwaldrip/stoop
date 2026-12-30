use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

const PIN: &str = "0123456789abcdef0123456789abcdef01234567";
static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Fixture(PathBuf);
impl Fixture {
    fn new(workflow: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "stoop-ci-setup-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(path.join(".github/workflows")).unwrap();
        fs::write(path.join(".github/workflows/ci.yml"), workflow).unwrap();
        Self(path)
    }
    fn workflow(&self) -> PathBuf {
        self.0.join(".github/workflows/ci.yml")
    }
    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_stoop"))
            .current_dir(&self.0)
            .args(["ci", "setup", "--action-ref", PIN])
            .args(args)
            .output()
            .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn output(output: &Output) -> String {
    format!(
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}
fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap()
}

const SIMPLE: &str = "name: CI\non: [push, pull_request]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - run: cargo test\n";

#[cfg(unix)]
#[test]
fn managed_setup_previews_and_saves_secret_only_when_missing() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new(SIMPLE);
    let gh = f.0.join("gh");
    fs::write(
        &gh,
        r#"#!/bin/sh
case "$*" in
  "api repos/example/repo --jq .permissions.admin") echo true ;;
  "api repos/example/repo/actions/secrets/STOOP_SECRET_KEY")
    if [ -f "$FAKE_STATE" ]; then echo '{}'; else echo 'HTTP 404' >&2; exit 1; fi ;;
  "secret set STOOP_SECRET_KEY --repo example/repo")
    IFS= read -r key || :
    case "$key" in stoopsk1_*) ;; *) exit 2 ;; esac
    [ "${#key}" -eq 52 ] || exit 3
    [ ! -f "$FAKE_STATE" ] || exit 4
    printf saved > "$FAKE_STATE" ;;
  *) exit 5 ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_stoop"))
            .current_dir(&f.0)
            .args([
                "ci",
                "setup",
                "--action-ref",
                PIN,
                "--repository",
                "example/repo",
                "--shared-passes",
                "managed",
            ])
            .args(args)
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    f.0.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .env("FAKE_STATE", f.0.join("secret-state"))
            .output()
            .unwrap()
    };
    let preview = run(&[]);
    assert!(preview.status.success(), "{}", output(&preview));
    assert_eq!(read(&f.workflow()), SIMPLE);
    assert!(!f.0.join("secret-state").exists());
    assert!(!run(&["--check"]).status.success());
    assert!(!f.0.join("secret-state").exists());
    let written = run(&["--write"]);
    assert!(written.status.success(), "{}", output(&written));
    assert!(!output(&written).contains("stoopsk1_"));
    assert_eq!(read(&f.0.join("secret-state")), "saved");
    let workflow = read(&f.workflow());
    assert_eq!(workflow.matches("shared-passes: managed").count(), 2);
    assert_eq!(
        workflow
            .matches("STOOP_SECRET_KEY: ${{ secrets.STOOP_SECRET_KEY }}")
            .count(),
        2
    );
    assert!(workflow.contains("id-token"));
    assert!(run(&["--check"]).status.success());
    let repeated = run(&["--write"]);
    assert!(repeated.status.success(), "{}", output(&repeated));
    assert_eq!(read(&f.workflow()), workflow);

    let upgrade = Command::new(env!("CARGO_BIN_EXE_stoop"))
        .current_dir(&f.0)
        .args(["ci", "setup", "--write"])
        .output()
        .unwrap();
    assert!(upgrade.status.success(), "{}", output(&upgrade));
    let upgraded = read(&f.workflow());
    assert_eq!(upgraded.matches("jwaldrip/stoop@v0").count(), 2);
    assert_eq!(upgraded.matches("shared-passes: managed").count(), 2);
    assert_eq!(
        upgraded
            .matches("STOOP_SECRET_KEY: ${{ secrets.STOOP_SECRET_KEY }}")
            .count(),
        2
    );
}

#[cfg(unix)]
#[test]
fn managed_key_only_ignores_workflows_and_requires_explicit_arguments() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new("not: [valid");
    let gh = f.0.join("gh");
    fs::write(&gh, r#"#!/bin/sh
case "$*" in
  "api repos/example/repo --jq .permissions.admin") echo true ;;
  "api repos/example/repo/actions/secrets/STOOP_SECRET_KEY") echo 'HTTP 404' >&2; exit 1 ;;
  "secret set STOOP_SECRET_KEY --repo example/repo") IFS= read -r key || :; case "$key" in stoopsk1_*) exit 0 ;; *) exit 1 ;; esac ;;
  *) exit 2 ;;
esac
"#).unwrap();
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_stoop"))
            .current_dir(&f.0)
            .args(["ci", "setup"])
            .args(args)
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    f.0.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .output()
            .unwrap()
    };
    for args in [
        &["--key-only", "--write", "--repository", "example/repo"][..],
        &[
            "--key-only",
            "--shared-passes",
            "managed",
            "--repository",
            "example/repo",
        ][..],
        &["--key-only", "--shared-passes", "managed", "--write"][..],
    ] {
        assert!(!run(args).status.success());
    }
    let result = run(&[
        "--key-only",
        "--shared-passes",
        "managed",
        "--write",
        "--repository",
        "example/repo",
    ]);
    assert!(result.status.success(), "{}", output(&result));
    assert!(!output(&result).contains("stoopsk1_"));
    assert_eq!(read(&f.workflow()), "not: [valid");
}

#[cfg(unix)]
#[test]
fn managed_setup_refuses_indeterminate_secret_state_without_writing() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new(SIMPLE);
    let gh = f.0.join("gh");
    fs::write(&gh, "#!/bin/sh\ncase \"$*\" in *permissions.admin*) echo true ;; *) echo 'HTTP 403' >&2; exit 1 ;; esac\n").unwrap();
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_stoop"))
        .current_dir(&f.0)
        .args([
            "ci",
            "setup",
            "--action-ref",
            PIN,
            "--repository",
            "example/repo",
            "--shared-passes",
            "managed",
            "--write",
        ])
        .env(
            "PATH",
            format!(
                "{}:{}",
                f.0.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert_eq!(read(&f.workflow()), SIMPLE);
}

#[cfg(unix)]
#[test]
fn a_public_repository_gets_no_secret() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new(SIMPLE);
    let gh = f.0.join("gh");
    // Anything but the visibility question, a secret included, fails the run.
    fs::write(
        &gh,
        "#!/bin/sh\n[ \"$*\" = \"api repos/example/repo --jq .private\" ] && echo false && exit 0\necho \"unexpected gh $*\" >&2\nexit 2\n",
    )
    .unwrap();
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!(
        "{}:{}",
        f.0.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let result = Command::new(env!("CARGO_BIN_EXE_stoop"))
        .current_dir(&f.0)
        .args(["ci", "setup", "--shared-passes", "managed", "--key-only"])
        .args(["--write", "--repository", "example/repo"])
        .env("PATH", path)
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", output(&result));
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("needs no STOOP_SECRET_KEY"),
        "{}",
        output(&result)
    );
}

#[test]
fn ci_key_prints_one_new_key_and_nothing_else() {
    let key = || {
        let result = Command::new(env!("CARGO_BIN_EXE_stoop"))
            .args(["ci", "key"])
            .output()
            .unwrap();
        assert!(result.status.success(), "{}", output(&result));
        assert!(result.stderr.is_empty(), "{}", output(&result));
        String::from_utf8(result.stdout).unwrap()
    };
    let first = key();
    assert!(first.starts_with("stoopsk1_"), "{first}");
    assert_eq!(first.len(), "stoopsk1_".len() + 43, "{first:?}");
    assert_ne!(first, key());
}

#[test]
fn managed_setup_checks_scope_even_when_the_job_cannot_be_planned() {
    let source = SIMPLE.replace(
        "      - run: cargo test",
        "      - uses: jwaldrip/stoop@v0\n        with:\n          shared-passes: managed\n      - run: cargo test ${{ matrix.package }}\n        shell: stoop sh {0}",
    );
    for scope in ["          scope: bad/name\n", "          scope: a.b\n"] {
        let workflow = source.replace(
            "          shared-passes:",
            &format!("{scope}          shared-passes:"),
        );
        let f = Fixture::new(&workflow);
        for mode in ["--check", "--write"] {
            let result = f.run(&[mode]);
            assert!(!result.status.success(), "{}", output(&result));
            assert!(
                String::from_utf8_lossy(&result.stderr)
                    .contains("test: managed sharing requires with.scope"),
                "{}",
                output(&result)
            );
            assert_eq!(read(&f.workflow()), workflow);
        }
    }
    // Without the input the Action uses the job ID.
    for scope in [
        "",
        "          scope: ''\n",
        "          scope: test\n",
        "          scope: test-${{ matrix.package }}\n",
    ] {
        let f = Fixture::new(&source.replace(
            "          shared-passes:",
            &format!("{scope}          shared-passes:"),
        ));
        let result = f.run(&["--format", "json"]);
        assert!(result.status.success(), "{}", output(&result));
    }
}

#[test]
fn managed_action_inventory_accepts_only_the_exact_secret_environment() {
    let source = SIMPLE.replace(
        "      - run: cargo test",
        "      - uses: jwaldrip/stoop@v0\n        with:\n          scope: checks\n          shared-passes: managed\n        env:\n          STOOP_SECRET_KEY: ${{ secrets.STOOP_SECRET_KEY }}\n      - run: cargo test\n        shell: stoop sh {0}",
    );
    for (workflow, eligible) in [
        (source.clone(), true),
        (
            source.replace(
                "STOOP_SECRET_KEY: ${{ secrets.STOOP_SECRET_KEY }}",
                "STOOP_SECRET_KEY: ${{ secrets.STOOP_SECRET_KEY }}\n          STOOP_FULL: '1'",
            ),
            false,
        ),
        (
            source.replace("secrets.STOOP_SECRET_KEY", "secrets.OTHER"),
            false,
        ),
    ] {
        let f = Fixture::new(&workflow);
        let result = f.run(&["--format", "json"]);
        assert!(result.status.success(), "{}", output(&result));
        let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(report[0]["jobs"][0]["reason"].is_null(), eligible);
    }
}

#[test]
fn previews_then_writes_and_is_byte_idempotent() {
    let f = Fixture::new(SIMPLE);
    let preview = f.run(&["--format", "json"]);
    assert!(preview.status.success(), "{}", output(&preview));
    let reports: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(reports[0]["changed"], true);
    assert!(reports[0]["jobs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|j| j["id"] == "test" && !j["legs"].as_array().unwrap().is_empty()));
    assert_eq!(read(&f.workflow()), SIMPLE);
    assert!(!f.run(&["--check"]).status.success());
    let written = f.run(&["--write"]);
    assert!(written.status.success(), "{}", output(&written));
    let first = read(&f.workflow());
    assert!(first.contains("fetch-depth: 0"));
    assert!(first.contains("persist-credentials: false"));
    assert!(first.contains("run: stoop plan --ci --format github"));
    assert!(first.contains("shell: stoop sh {0}"));
    assert!(first.contains("jwaldrip/stoop@0123456789abcdef0123456789abcdef01234567"));
    let check = f.run(&["--check"]);
    assert!(check.status.success(), "{}", output(&check));
    let again = f.run(&["--write"]);
    assert!(again.status.success(), "{}", output(&again));
    assert_eq!(read(&f.workflow()), first);
}

#[test]
fn static_matrix_preserves_strategy_and_transports_identity() {
    let f = Fixture::new("name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    env: {SHARD_PART: '${{ matrix.shard }}'}\n    strategy:\n      fail-fast: false\n      matrix:\n        shard: [1, 2]\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - run: cargo test --test ${{ matrix.shard }}\n");
    let result = f.run(&[
        "--write",
        "--identity-env",
        "SHARD_PART",
        "--optional-matrix",
        "test",
    ]);
    assert!(result.status.success(), "{}", output(&result));
    let text = read(&f.workflow());
    assert!(text.contains("fail-fast: false"));
    assert!(text.contains("matrix-test"));
    assert!(text.contains("toJSON(matrix)"));
    assert!(text.contains("identity-env: \"SHARD_PART\""));
    assert!(f
        .run(&["--check", "--identity-env", "SHARD_PART"])
        .status
        .success());
}

#[test]
fn ambiguous_jobs_cannot_share_a_key_and_a_declared_variant_resolves_it() {
    let jobs = SIMPLE.replace("    steps:", "    env: {SUITE: unit}\n    steps:") +
        "  integration:\n    runs-on: ubuntu-latest\n    env: {SUITE: integration}\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - run: cargo test\n";
    let f = Fixture::new(&jobs);
    let collision = f.run(&["--write"]);
    assert!(!collision.status.success());
    assert!(output(&collision).contains("duplicate command key"));
    assert_eq!(read(&f.workflow()), jobs);
    let distinct = f.run(&["--write", "--identity-env", "SUITE", "--format", "json"]);
    assert!(distinct.status.success(), "{}", output(&distinct));
    let report: serde_json::Value = serde_json::from_slice(&distinct.stdout).unwrap();
    let rows = &report[0]["jobs"];
    assert_ne!(
        rows[0]["legs"][0]["commands"][0],
        rows[1]["legs"][0]["commands"][0]
    );
    assert!(f.run(&["--check"]).status.success());
}

#[test]
fn never_replaces_dependency_contracts_or_wraps_an_external_effect() {
    for extra in [
        "    if: success()\n",
        "    outputs:\n      id: value\n",
        "    permissions:\n      contents: write\n",
    ] {
        let text = SIMPLE.replace("    steps:", &format!("{extra}    steps:"));
        let f = Fixture::new(&text);
        assert!(f.run(&["--write"]).status.success());
        assert_eq!(read(&f.workflow()), text);
    }
    for text in [SIMPLE.replace("cargo test", "npm publish"), format!("{SIMPLE}  required:\n    needs: test\n    runs-on: ubuntu-latest\n    steps:\n      - run: test -n ok\n")] {
        let f = Fixture::new(&text);
        let result = f.run(&["--write"]);
        assert!(result.status.success(), "{}", output(&result));
        assert_eq!(read(&f.workflow()), text);
    }
}

#[test]
fn dynamic_leg_inventory_is_stable_across_order_and_run_metadata() {
    let f = Fixture::new("name: CI\non: push\njobs:\n  test:\n    name: ${{ matrix.leg.name }}\n    needs: [scope]\n    strategy:\n      matrix: ${{ fromJSON(needs.scope.outputs.legs_test) }}\n    runs-on: ${{ matrix.leg.runner }}\n    defaults:\n      run:\n        shell: ${{ matrix.leg.shell }}\n    steps:\n      - uses: jwaldrip/stoop@0123456789abcdef0123456789abcdef01234567\n        with:\n          scope: ${{ matrix.leg.scope }}\n      - name: Run\n        run: ${{ matrix.leg.run }}\n");
    let mut keys = Vec::new();
    for round in 1..=2 {
        let mut legs: Vec<_> = (1..=5).map(|n| serde_json::json!({"leg": {"name":format!("Part {n}"), "id":format!("test-{n}-of-5"), "runner":"ubuntu-latest", "shell":"stoop sh {0}", "scope":"tests", "run":"cargo test", "commit":round }})).collect();
        if round == 2 {
            legs.reverse();
        }
        fs::write(
            f.0.join("legs.json"),
            serde_json::json!({"include":legs}).to_string(),
        )
        .unwrap();
        let result = f.run(&["--matrix", "test=legs.json", "--write", "--format", "json"]);
        assert!(result.status.success(), "{}", output(&result));
        let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        let by_name: std::collections::BTreeMap<_, _> = report[0]["jobs"][0]["legs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|leg| (leg["name"].to_string(), leg["commands"][0].to_string()))
            .collect();
        assert_eq!(
            by_name
                .values()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            5
        );
        keys.push(by_name);
    }
    assert_eq!(keys[0], keys[1]);
    let text = read(&f.workflow());
    assert!(text.contains("toJSON(matrix.leg.id)"));
    assert!(!text.contains("stoop-plan:"));
}

#[test]
fn static_matrix_is_not_pruned_without_explicit_permission() {
    let source = "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    strategy:\n      matrix:\n        shard: [1, 2]\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - uses: jwaldrip/stoop@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v0.1.0\n        with:\n          scope: checks\n      - run: cargo test\n        shell: stoop sh {0}\n";
    let f = Fixture::new(source);
    let result = f.run(&["--write"]);
    assert!(result.status.success(), "{}", output(&result));
    let text = read(&f.workflow());
    assert!(text.contains("shard: [1, 2]"));
    assert!(!text.contains("stoop-plan:"));
    assert!(text.contains("matrix: ${{ toJSON(matrix) }}"));
    assert!(text.contains(&format!("jwaldrip/stoop@{PIN}")));
    assert!(!text.contains("# v0.1.0"));
    assert!(f.run(&["--check"]).status.success());
}

#[test]
fn matrix_fallback_keeps_original_axis_order_and_survives_rerun() {
    let source = "name: CI\non: push\njobs:\n  test:\n    name: test ${{ matrix.z }} ${{ matrix.a }}\n    runs-on: ubuntu-latest\n    strategy:\n      matrix:\n        z: [one, two]\n        a: [three, four]\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - run: cargo test -- ${{ matrix.z }} ${{ matrix.a }}\n";
    let f = Fixture::new(source);
    let result = f.run(&["--write", "--optional-matrix", "test"]);
    assert!(result.status.success(), "{}", output(&result));
    let first = read(&f.workflow());
    assert!(first.contains(r#"{"z":["one","two"],"a":["three","four"]}"#));
    assert!(first.contains("needs.stoop-plan.result == ''success''"));
    assert!(first.contains("needs.stoop-plan.result != 'success'"));
    let check = f.run(&["--check"]);
    assert!(check.status.success(), "{}", output(&check));
    assert_eq!(first, read(&f.workflow()));
}

#[test]
fn default_ref_upgrades_sha_to_v0_without_github() {
    let old = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let source = SIMPLE.replace("      - run: cargo test", &format!("      - uses: jwaldrip/stoop@{old} # v0.1.0\n        with:\n          scope: checks\n      - run: cargo test\n        shell: stoop sh {{0}}"));
    let f = Fixture::new(&source);
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_stoop"))
            .current_dir(&f.0)
            .env("PATH", &f.0)
            .args(["ci", "setup"])
            .args(args)
            .output()
            .unwrap()
    };
    let result = run(&["--write"]);
    assert!(result.status.success(), "{}", output(&result));
    let text = read(&f.workflow());
    assert!(!text.contains(old));
    assert_eq!(text.matches("jwaldrip/stoop@v0").count(), 2);
    assert!(!text.contains("# v0.1.0"));
    let check = run(&["--check"]);
    assert!(check.status.success(), "{}", output(&check));
    assert_eq!(read(&f.workflow()), text);
    let explicit = run(&["--write", "--action-ref", PIN]);
    assert!(explicit.status.success(), "{}", output(&explicit));
    assert_eq!(
        read(&f.workflow())
            .matches(&format!("jwaldrip/stoop@{PIN}"))
            .count(),
        2
    );
    let restored = run(&["--write", "--action-ref", "v0"]);
    assert!(restored.status.success(), "{}", output(&restored));
    assert_eq!(read(&f.workflow()).matches("jwaldrip/stoop@v0").count(), 2);
}

#[test]
fn generated_planner_pin_refresh_rejects_extra_inputs() {
    let f = Fixture::new(SIMPLE);
    let written = f.run(&["--write"]);
    assert!(written.status.success(), "{}", output(&written));
    let original = read(&f.workflow());
    let other = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let refreshed = Command::new(env!("CARGO_BIN_EXE_stoop"))
        .current_dir(&f.0)
        .args(["ci", "setup", "--write", "--action-ref", other])
        .output()
        .unwrap();
    assert!(refreshed.status.success(), "{}", output(&refreshed));
    let now = read(&f.workflow());
    assert_eq!(now.matches(&format!("jwaldrip/stoop@{other}")).count(), 2);
    assert!(!now.contains(PIN));
    let drifted = original.replacen(
        "          scope: stoop-plan\n",
        "          scope: stoop-plan\n          extra: value\n",
        1,
    );
    fs::write(f.workflow(), &drifted).unwrap();
    let result = f.run(&["--write"]);
    assert!(!result.status.success(), "{}", output(&result));
    assert_eq!(read(&f.workflow()), drifted);
}

#[test]
fn matrix_selection_requires_a_unique_job_in_selected_workflows() {
    let f = Fixture::new(SIMPLE);
    fs::write(f.0.join(".github/workflows/other.yml"), SIMPLE).unwrap();
    let ambiguous = f.run(&["--optional-matrix", "test"]);
    assert!(!ambiguous.status.success());
    assert!(output(&ambiguous).contains("ambiguous"));
    let missing = f.run(&["--optional-matrix", "unknown"]);
    assert!(!missing.status.success());
    assert!(output(&missing).contains("not found"));
    fs::write(f.0.join("legs.json"), r#"{"include":[{"shard":1}]}"#).unwrap();
    let supplied = f.run(&["--matrix", "test=legs.json"]);
    assert!(!supplied.status.success());
    assert!(output(&supplied).contains("ambiguous"));
}

#[test]
fn duplicate_keys_and_aliases_are_refused_without_writing() {
    for source in [
        "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    runs-on: windows-latest\n    steps: []\n",
        "name: CI\non: push\njobs:\n  test: &base\n    runs-on: ubuntu-latest\n    steps: []\n  second: *base\n",
        "name: CI\non: push\njobs: [broken\n",
    ] {
        let f = Fixture::new(source);
        let result = f.run(&["--write"]);
        assert!(!result.status.success(), "{}", output(&result));
        assert_eq!(read(&f.workflow()), source);
    }
}

#[test]
fn existing_stoop_action_gets_dynamic_matrix_identity_without_gating() {
    let source = "name: CI\non: push\njobs:\n  test:\n    name: ${{ matrix.leg.name }}\n    runs-on: ubuntu-latest\n    strategy:\n      matrix: ${{ fromJSON(needs.scope.outputs.legs_test) }}\n    needs: [scope]\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - uses: jwaldrip/stoop@0123456789abcdef0123456789abcdef01234567\n        with:\n          scope: ${{ matrix.leg.id }}\n      - run: cargo test\n        shell: stoop sh {0}\n";
    let f = Fixture::new(source);
    let result = f.run(&["--write"]);
    assert!(result.status.success(), "{}", output(&result));
    let text = read(&f.workflow());
    assert!(text.contains("matrix: ${{ toJSON(matrix) }}"));
    assert!(text.contains("needs: [scope]"));
    assert!(!text.contains("stoop-plan:"));
    let check = f.run(&["--check"]);
    assert!(check.status.success(), "{}", output(&check));
}

#[test]
fn preserves_multiline_run_and_comments() {
    let source = "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - run: |\n          printf 'a\\n'\n\n          printf 'b\\n'\n        # explain the command\n";
    let f = Fixture::new(source);
    let result = f.run(&["--write"]);
    assert!(result.status.success(), "{}", output(&result));
    let text = read(&f.workflow());
    assert!(text.contains("printf 'a\\n'\n\n          printf 'b\\n'\n        # explain the command\n        shell: stoop sh {0}"));
    assert!(f.run(&["--check"]).status.success());
}

#[test]
fn preserves_crlf_and_refuses_flow_job_edits() {
    let source = SIMPLE.replace('\n', "\r\n");
    let f = Fixture::new(&source);
    let result = f.run(&["--write"]);
    assert!(result.status.success(), "{}", output(&result));
    let text = read(&f.workflow());
    assert!(!text.replace("\r\n", "").contains('\n'));
    assert!(f.run(&["--check"]).status.success());

    let source = "name: CI\non: push\njobs:\n  test: {runs-on: ubuntu-latest, steps: [{uses: 'actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683'}, {run: cargo test}]}\n";
    let f = Fixture::new(source);
    let result = f.run(&["--write"]);
    assert!(!result.status.success(), "{}", output(&result));
    assert_eq!(read(&f.workflow()), source);
}

//! Outside-root lookup misses in unit proofs and split decisions.
#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

#[allow(dead_code)]
#[path = "../src/ignore.rs"]
mod fixture_ignore;
#[path = "fixture_ignore/mod.rs"]
mod pathutil;

mod support;
mod units_common;

use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};
use units_common::*;

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Shadow(PathBuf);

impl Shadow {
    fn new() -> Self {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!(
                "stoop-misses-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir_all(&path).unwrap();
        let path = fs::canonicalize(path).unwrap();
        pathutil::assert_not_default_ignored(&path);
        Self(path)
    }

    fn path_env(&self) -> String {
        format!("{}:/usr/bin:/bin", self.0.display())
    }

    fn install_grep(&self, exit: i32) {
        install_grep(&self.0, exit);
    }
}

impl Drop for Shadow {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn install_grep(dir: &Path, exit: i32) {
    fs::create_dir_all(dir).unwrap();
    let path = dir.join("grep");
    fs::write(&path, format!("#!/bin/sh\nexit {exit}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn env(path: &str) -> [(&str, &str); 2] {
    [("STOOP_SPLIT", "1"), ("PATH", path)]
}

fn learn(s: &Suite, path: &str) {
    s.write("tests/b.flag", "ok\n");
    let out = s.hook(&env(path));
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    assert_eq!(s.bundle().unwrap()["state"]["status"], "ready");
    s.clear_log();
}

fn edit_a(s: &Suite) {
    s.write("tests/a.t", "src/shared.src\n\n");
}

fn assert_full_for(out: &Output, missing: &Path) {
    assert_eq!(code(out), 1, "{}", text(&out.stderr));
    let stderr = text(&out.stderr);
    assert!(stderr.contains("stoop: run full "), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "{} appeared outside the repository",
            missing.display()
        )),
        "{stderr}"
    );
}

fn version_entries(bundle: &Value, unit: &str, field: &str) -> Vec<Value> {
    let table = bundle["table"].as_array().unwrap();
    let version = &bundle["units"][unit][0];
    let Some(deltas) = version[field].as_array() else {
        return Vec::new();
    };
    let mut index = 0usize;
    deltas
        .iter()
        .map(|delta| {
            index += delta.as_u64().unwrap() as usize;
            table[index].clone()
        })
        .collect()
}

fn assert_missing_socket_invalidates_unit_proof(ignored: bool) {
    let s = Suite::new();
    let outside = Shadow::new();
    fs::create_dir_all(s.root.join(".stoop")).unwrap();
    let socket = if ignored {
        s.root.join(".stoop/s")
    } else {
        outside.0.join("s")
    };
    let runner = include_str!("fixtures/hook/t").replace(
        "\tnote \"ran=$1\"\n",
        "\tnote \"ran=$1\"\n\tpython3 -c 'import errno, os, socket; s=socket.socket(socket.AF_UNIX); assert s.connect_ex(os.environ[\"SOCKET_PATH\"]) in (0, errno.ENOENT); s.close()' || exit 1\n",
    );
    s.executable("t", &runner);
    s.write("tests/b.flag", "ok\n");
    let name = socket.to_str().unwrap();
    let environment = [("STOOP_SPLIT", "1"), ("SOCKET_PATH", name)];
    let first = s.hook(&environment);
    assert_eq!(code(&first), 0, "{}", text(&first.stderr));
    let bundle = s.bundle().expect("a unit bundle was recorded");
    for unit in ["tests/a.t", "tests/b.t", "tests/c.t"] {
        assert!(
            version_entries(&bundle, unit, "inputs")
                .iter()
                .any(|entry| entry["path"] == name && entry["id"] == "socket:absent"),
            "{unit}: {bundle}"
        );
    }
    s.clear_log();
    let unchanged = s.hook(&environment);
    assert!(
        text(&unchanged.stderr).contains("stoop: skip"),
        "{}",
        text(&unchanged.stderr)
    );
    edit_a(&s);
    let subset = s.hook(&environment);
    assert_eq!(code(&subset), 0, "{}", text(&subset.stderr));
    assert!(
        text(&subset.stderr).contains("whole command's socket proof"),
        "{}",
        text(&subset.stderr)
    );
    assert!(s.launches()[0].args.is_empty());
    s.clear_log();
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let appeared = s.hook(&environment);
    let stderr = text(&appeared.stderr);
    assert!(
        !stderr.contains("stoop: skip") && stderr.contains(name),
        "{stderr}"
    );
    assert!(!s.launches().is_empty(), "{stderr}");
    drop(listener);
}

#[test]
fn ignored_socket_absence_invalidates_unit_proofs() {
    assert_missing_socket_invalidates_unit_proof(true);
}

#[test]
fn outside_socket_absence_invalidates_unit_proofs() {
    assert_missing_socket_invalidates_unit_proof(false);
}

#[test]
fn a_kept_socket_fact_forces_full_run_before_an_affected_unit_can_change_it() {
    let s = Suite::new();
    fs::create_dir_all(s.root.join(".stoop")).unwrap();
    let live = s.outside.join("live.sock");
    let listener = std::os::unix::net::UnixListener::bind(&live).unwrap();
    let runner = include_str!("fixtures/hook/t").replace(
        "\tnote \"ran=$1\"\n",
        "\tnote \"ran=$1\"\n\tif [ \"$1\" = tests/a.t ] && grep -q 'src/activation.src' \"$ROOT/tests/a.t\"; then\n\t\tln -s \"$LIVE_SOCKET\" \"$ROOT/.stoop/s\"\n\tfi\n\tif [ \"$1\" = tests/b.t ]; then\n\t\tif [ \"$TESTS\" = 1 ]; then\n\t\t\tpython3 -c 'import errno,socket; s=socket.socket(socket.AF_UNIX); assert s.connect_ex(\".stoop/s\") == errno.ENOENT' || exit 1\n\t\telif [ -L \"$ROOT/.stoop/s\" ]; then\n\t\t\texit 1\n\t\tfi\n\tfi\n",
    );
    s.executable("t", &runner);
    s.write("tests/b.flag", "ok\n");
    s.write("src/activation.src", "activation\n");
    let live_name = live.to_str().unwrap();
    let environment = [("STOOP_SPLIT", "1"), ("LIVE_SOCKET", live_name)];
    let first = s.hook(&environment);
    assert_eq!(code(&first), 0, "{}", text(&first.stderr));
    let bundle = s.bundle().unwrap();
    assert!(version_entries(&bundle, "tests/b.t", "inputs")
        .iter()
        .any(|entry| entry["id"] == "socket:absent"));
    s.clear_log();
    s.write("tests/a.t", "src/shared.src\nsrc/activation.src\n");
    let result = s.hook(&environment);
    let stderr = text(&result.stderr);
    assert_ne!(code(&result), 0, "{stderr}");
    assert!(stderr.contains("kept unit's socket proof"), "{stderr}");
    assert!(s.launches()[0].args.is_empty(), "{stderr}");
    assert!(s.launches()[0]
        .lines
        .iter()
        .any(|line| line == "ran=tests/b.t"));
    drop(listener);
}

#[test]
fn runner_only_socket_fact_forces_the_full_form_before_any_unit_launch() {
    let s = Suite::new();
    fs::create_dir_all(s.root.join(".stoop")).unwrap();
    let live = s.outside.join("runner-live.sock");
    let listener = std::os::unix::net::UnixListener::bind(&live).unwrap();
    let runner = include_str!("fixtures/hook/t")
        .replace(
            "if [ \"$TESTS\" = 0 ]; then\n\tcd \"$ROOT\"",
            "if [ \"$TESTS\" = 0 ]; then\n\tpython3 -c 'import errno,os,socket,sys; s=socket.socket(socket.AF_UNIX); sys.exit(0 if s.connect_ex(os.environ[\"SOCKET_PATH\"]) == errno.ENOENT else 1)' || exit 1\n\tcd \"$ROOT\"",
        )
        .replace(
            "\tnote \"ran=$1\"\n",
            "\tnote \"ran=$1\"\n\tif [ \"$1\" = tests/a.t ] && grep -q 'src/activation.src' \"$ROOT/tests/a.t\"; then\n\t\tln -s \"$LIVE_SOCKET\" \"$SOCKET_PATH\"\n\tfi\n",
        );
    s.executable("t", &runner);
    s.write("tests/b.flag", "ok\n");
    s.write("src/activation.src", "activation\n");
    let socket = s.root.join(".stoop/s");
    let environment = [
        ("STOOP_SPLIT", "1"),
        ("LIVE_SOCKET", live.to_str().unwrap()),
        ("SOCKET_PATH", socket.to_str().unwrap()),
    ];
    let first = s.hook(&environment);
    assert_eq!(code(&first), 0, "{}", text(&first.stderr));
    let bundle = s.bundle().unwrap();
    for unit in ROSTER {
        assert!(!version_entries(&bundle, unit, "inputs")
            .iter()
            .any(|input| input["id"] == "socket:absent"));
    }
    s.clear_log();
    s.write("tests/a.t", "src/shared.src\nsrc/activation.src\n");
    let result = s.hook(&environment);
    let stderr = text(&result.stderr);
    assert_eq!(code(&result), 0, "{stderr}");
    assert!(stderr.contains("whole command's socket proof"), "{stderr}");
    assert!(s.launches()[0].args.is_empty(), "{stderr}");
    assert!(socket.exists());
    drop(listener);
}

#[test]
fn a_dangling_socket_link_refuses_recording() {
    use std::os::unix::fs::symlink;
    let s = Suite::new();
    let outside = Shadow::new();
    let link = s.root.join("service.sock");
    symlink(outside.0.join("s"), &link).unwrap();
    let runner = include_str!("fixtures/hook/t").replace(
        "\tnote \"ran=$1\"\n",
        "\tnote \"ran=$1\"\n\tpython3 -c 'import errno, os, socket; s=socket.socket(socket.AF_UNIX); assert s.connect_ex(os.environ[\"SOCKET_PATH\"]) == errno.ENOENT; s.close()' || exit 1\n",
    );
    s.executable("t", &runner);
    s.write("tests/b.flag", "ok\n");
    let name = link.to_str().unwrap();
    let first = s.hook(&[("STOOP_SPLIT", "1"), ("SOCKET_PATH", name)]);
    let stderr = text(&first.stderr);
    assert_eq!(code(&first), 0, "{stderr}");
    assert!(
        stderr.contains("not recorded") && stderr.contains("local service"),
        "{stderr}"
    );
    assert!(s.proofs().is_empty());
}

fn runner_with_whole_socket_check() -> String {
    include_str!("fixtures/hook/t").replace(
        "if [ \"$TESTS\" = 0 ]; then\n\tcd \"$ROOT\"",
        "if [ \"$TESTS\" = 0 ]; then\n\tpython3 -c 'import errno,os,socket; s=socket.socket(socket.AF_UNIX); assert s.connect_ex(os.environ[\"SOCKET_PATH\"]) == errno.ENOENT' || exit 1\n\tcd \"$ROOT\"",
    )
}

#[test]
fn legacy_attribution_refuses_socket_backed_and_missing_whole_proofs() {
    for missing in [false, true] {
        let s = Suite::new();
        s.executable("t", &runner_with_whole_socket_check());
        s.write("tests/b.flag", "ok\n");
        let socket = s.outside.join("missing.sock");
        let env = [("SOCKET_PATH", socket.to_str().unwrap())];
        let first = s.hook(&env);
        assert_eq!(code(&first), 0, "{}", text(&first.stderr));
        let mut bundle = s.bundle().expect("whole proof recorded a suite bundle");
        assert!(bundle["units"].as_object().unwrap().is_empty(), "{bundle}");
        if missing {
            bundle["whole"] = Value::String("missing-proof".into());
            fs::write(
                s.bundle_path().unwrap(),
                serde_json::to_vec(&bundle).unwrap(),
            )
            .unwrap();
        }
        s.write("src/shared.src", "changed\n");
        let explained = s
            .stoop(&s.root)
            .args(["explain", "--root"])
            .arg(&s.root)
            .args(["--", "./t", HOOK])
            .env("SOCKET_PATH", socket.to_str().unwrap())
            .output()
            .unwrap();
        let why = text(&explained.stderr);
        assert!(
            why.contains("saved whole proof is missing, foreign, or depends on a socket"),
            "{why}"
        );
        s.clear_log();
        let result = s.hook(&env);
        let stderr = text(&result.stderr);
        assert_eq!(code(&result), 0, "{stderr}");
        assert!(
            stderr.contains("saved whole proof is missing, foreign, or depends on a socket"),
            "{stderr}"
        );
        assert_eq!(s.launches().len(), 1, "{stderr}");
        assert!(s.launches()[0].args.is_empty(), "{stderr}");
    }
}

// This checks the relocated switch-off wiring. Its socket fact also triggers the
// socket-presence refusal; the marker-only bundle unit test isolates the root check.
#[test]
fn legacy_attribution_refuses_a_socket_proof_from_another_checkout() {
    let source = Suite::new();
    let mut relocated = Suite::new();
    relocated.log.clone_from(&source.log);
    let runner = runner_with_whole_socket_check();
    for s in [&source, &relocated] {
        s.executable("t", &runner);
        s.write("tests/b.flag", "ok\n");
        s.write(".stoopignore", ".git\n");
        s.git("feature");
        let status = std::process::Command::new("git")
            .current_dir(&s.root)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &s.outside)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args([
                "remote",
                "add",
                "origin",
                "https://example.invalid/stoop/test.git",
            ])
            .status()
            .unwrap();
        assert!(status.success());
    }
    let store = source.outside.join("shared-store");
    let socket = source.outside.join("missing.sock");
    let env = [
        ("HOME", source.outside.to_str().unwrap()),
        ("STOOP_STORE", store.to_str().unwrap()),
        ("STOOP_DEFAULT_BRANCH", "main"),
        ("SOCKET_PATH", socket.to_str().unwrap()),
    ];
    let first = source.hook(&env);
    assert_eq!(code(&first), 0, "{}", text(&first.stderr));
    assert!(
        text(&first.stderr).contains("stoop: recorded "),
        "{}",
        text(&first.stderr)
    );
    relocated.write("src/shared.src", "changed\n");
    let explained = relocated
        .stoop(&relocated.root)
        .args(["explain", "--root"])
        .arg(&relocated.root)
        .args(["--", "./t", HOOK])
        .env("STOOP_STORE", &store)
        .env("STOOP_DEFAULT_BRANCH", "main")
        .env("HOME", &source.outside)
        .env("SOCKET_PATH", &socket)
        .output()
        .unwrap();
    let why = text(&explained.stderr);
    assert!(
        why.contains("saved whole proof is missing, foreign, or depends on a socket"),
        "{why}"
    );
    relocated.clear_log();
    let result = relocated.hook(&env);
    let stderr = text(&result.stderr);
    assert_eq!(code(&result), 0, "{stderr}");
    assert!(
        stderr.contains("saved whole proof is missing, foreign, or depends on a socket"),
        "{stderr}"
    );
    assert_eq!(relocated.launches().len(), 1, "{stderr}");
    assert!(relocated.launches()[0].args.is_empty(), "{stderr}");
}

#[test]
fn an_ordinary_dangling_link_lookup_remains_refused() {
    use std::os::unix::fs::symlink;
    let s = Suite::new();
    let outside = Shadow::new();
    let link = s.root.join("service.sock");
    symlink(outside.0.join("s"), &link).unwrap();
    let runner = include_str!("fixtures/hook/t").replace(
        "\tnote \"ran=$1\"\n",
        "\tnote \"ran=$1\"\n\tif [ \"$TESTS\" = 1 ] && [ \"$1\" = tests/b.t ]; then\n\t\tpython3 -c 'import os; os.path.exists(os.environ[\"SOCKET_PATH\"])'\n\tfi\n",
    );
    s.executable("t", &runner);
    s.write("tests/b.flag", "ok\n");
    let name = link.to_str().unwrap();
    let outcome = s.hook(&[("STOOP_SPLIT", "1"), ("SOCKET_PATH", name)]);
    let stderr = text(&outcome.stderr);
    assert_eq!(code(&outcome), 0, "{stderr}");
    assert!(stderr.contains("it followed service.sock to"), "{stderr}");
    assert!(s.bundle().unwrap()["units"].get("tests/b.t").is_none());
}

#[test]
fn a_tool_that_appears_earlier_on_path_takes_the_full_form() {
    let s = Suite::new();
    let shadow = Shadow::new();
    let path = shadow.path_env();
    learn(&s, &path);
    edit_a(&s);
    shadow.install_grep(0);
    let direct = s.direct(&s.root, &[], &env(&path));
    assert_eq!(code(&direct), 1, "{}", text(&direct.stderr));
    s.clear_log();
    let out = s.hook(&env(&path));
    assert_full_for(&out, &shadow.0.join("grep"));
    assert_eq!(s.launches()[0].args, Vec::<String>::new());
}

#[test]
fn a_failing_full_run_after_a_tool_appeared_keeps_the_suite_ready() {
    let s = Suite::new();
    let shadow = Shadow::new();
    let path = shadow.path_env();
    learn(&s, &path);
    shadow.install_grep(0);
    let out = s.hook(&[("STOOP_SPLIT", "1"), ("PATH", &path), ("STOOP_FULL", "1")]);
    assert_eq!(code(&out), 1, "{}", text(&out.stderr));
    assert_eq!(
        s.bundle().unwrap()["state"]["status"],
        "ready",
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn an_unrelated_file_outside_the_repository_keeps_the_subset() {
    let s = Suite::new();
    let shadow = Shadow::new();
    let path = shadow.path_env();
    learn(&s, &path);
    edit_a(&s);
    fs::write(shadow.0.join("unrelated"), "new\n").unwrap();
    let out = s.hook(&env(&path));
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    assert_eq!(
        s.launches()
            .iter()
            .map(|l| l.args.join(" "))
            .collect::<Vec<_>>(),
        ["tests/a.t"]
    );
}

#[test]
fn a_lookup_under_an_ignored_path_records_no_miss() {
    let s = Suite::new();
    let path = format!("{}:/usr/bin:/bin", s.outside.display());
    learn(&s, &path);
    let missing = s.outside.join("grep").to_string_lossy().into_owned();
    let bundle = s.bundle().unwrap();
    for unit in ["tests/a.t", "tests/b.t", "tests/c.t"] {
        assert!(version_entries(&bundle, unit, "misses")
            .iter()
            .all(|entry| entry["path"] != missing));
    }
    edit_a(&s);
    install_grep(&s.outside, 0);
    let out = s.hook(&env(&path));
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    assert_eq!(
        s.launches()
            .iter()
            .map(|l| l.args.join(" "))
            .collect::<Vec<_>>(),
        ["tests/a.t"]
    );
}

#[test]
fn the_unit_proof_records_each_missing_lookup_once() {
    let s = Suite::new();
    let shadow = Shadow::new();
    let path = shadow.path_env();
    learn(&s, &path);
    let bundle = s.bundle().unwrap();
    let missing = shadow.0.join("grep").to_string_lossy().into_owned();
    let misses = version_entries(&bundle, "tests/b.t", "misses");
    let matching: Vec<_> = misses
        .iter()
        .filter(|entry| entry["path"] == missing)
        .collect();
    assert_eq!(matching.len(), 1, "{misses:?}");
    assert_eq!(matching[0]["id"], "a");
    assert!(version_entries(&bundle, "tests/b.t", "inputs")
        .iter()
        .all(|entry| entry["path"] != missing));
}

#[test]
fn a_shadow_found_through_a_dotdot_path_entry_takes_the_full_form() {
    let s = Suite::new();
    let shadow = Shadow::new();
    fs::create_dir_all(shadow.0.join("x")).unwrap();
    fs::create_dir_all(shadow.0.join("bin")).unwrap();
    let lexical = shadow.0.join("x/../bin");
    let path = format!("{}:/usr/bin:/bin", lexical.display());
    learn(&s, &path);
    edit_a(&s);
    install_grep(&shadow.0.join("bin"), 0);
    let direct = s.direct(&s.root, &[], &env(&path));
    assert_eq!(code(&direct), 1, "{}", text(&direct.stderr));
    s.clear_log();
    let out = s.hook(&env(&path));
    assert_full_for(&out, &lexical.join("grep"));
}

#[test]
fn the_next_no_op_after_the_full_form_skips() {
    let s = Suite::new();
    let shadow = Shadow::new();
    let path = shadow.path_env();
    learn(&s, &path);
    edit_a(&s);
    shadow.install_grep(1);
    let out = s.hook(&env(&path));
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    s.clear_log();
    let out = s.hook(&env(&path));
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    assert!(s.launches().is_empty(), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("stoop: skip "));
}

#[test]
fn a_path_the_launch_created_outside_is_not_a_miss() {
    let s = Suite::new();
    let shadow = Shadow::new();
    let path = shadow.path_env();
    let created = shadow.0.join("created");
    let runner = include_str!("fixtures/hook/t").replace(
        "\tnote \"ran=$1\"\n",
        "\tnote \"ran=$1\"\n\tif [ \"$TESTS\" = 1 ] && [ \"$1\" = tests/b.t ]; then\n\t\t[ -e \"$MISS_CREATED\" ] || :\n\t\tprintf 'created\\n' > \"$MISS_CREATED\"\n\t\trm -f \"$MISS_CREATED\"\n\tfi\n",
    );
    s.executable("t", &runner);
    s.write("tests/b.flag", "ok\n");
    let created = created.to_string_lossy().into_owned();
    let out = s.hook(&[
        ("STOOP_SPLIT", "1"),
        ("PATH", &path),
        ("MISS_CREATED", &created),
    ]);
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    assert!(!Path::new(&created).exists());
    let bundle = s.bundle().unwrap();
    assert!(version_entries(&bundle, "tests/b.t", "misses")
        .iter()
        .all(|entry| entry["path"] != created));
}

#[test]
fn a_launch_with_more_than_1024_outside_misses_is_not_recorded() {
    let s = Suite::new();
    let shadow = Shadow::new();
    let path = shadow.path_env();
    let runner = include_str!("fixtures/hook/t").replace(
        "\tnote \"ran=$1\"\n",
        "\tnote \"ran=$1\"\n\tif [ \"$TESTS\" = 1 ] && [ \"$1\" = tests/b.t ]; then\n\t\ti=0\n\t\twhile [ \"$i\" -le 1024 ]; do\n\t\t\t[ -e \"$MISS_DIR/miss-$i\" ] || :\n\t\t\ti=$((i + 1))\n\t\tdone\n\tfi\n",
    );
    s.executable("t", &runner);
    s.write("tests/b.flag", "ok\n");
    let missing_dir = shadow.0.to_string_lossy().into_owned();
    let out = s.hook(&[
        ("STOOP_SPLIT", "1"),
        ("PATH", &path),
        ("MISS_DIR", &missing_dir),
    ]);
    let stderr = text(&out.stderr);
    assert_eq!(code(&out), 0, "{stderr}");
    assert!(
        stderr.contains("stoop: not recorded for tests/b.t: it looked for more than 1,024 missing paths outside the repository"),
        "{stderr}"
    );
    assert!(s.bundle().unwrap()["units"].get("tests/b.t").is_none());
}

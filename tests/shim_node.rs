//! Integration coverage for the Node.js runtime hook.
mod common;
mod support;

use common::shim::{require, tracer, ShimFixture};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const NODE_ENV: [(&str, &str); 2] = [("STOOP_SHIMS", "node"), ("STOOP_SHIM_DIAGNOSTIC", "1")];
#[cfg(debug_assertions)]
const DYNAMIC: &str = "console.log('DYNAMIC=' + (process.env['GITHUB_' + ['STOOP', 'PROBE'].join('_')] || '<unset>'));\n";

fn node() -> Option<PathBuf> {
    require("node", "node")
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn success(output: &Output) -> String {
    let value = text(output);
    assert!(output.status.success(), "{value}");
    value
}

#[cfg(debug_assertions)]
fn event_path_matches(event: &Value, expected: &Path) -> bool {
    let Some(actual) = event["p"].as_str() else {
        return false;
    };
    #[cfg(windows)]
    {
        fn normalize(path: &str) -> String {
            let path = path.replace('/', "\\");
            let path = path.strip_prefix(r"\\?\").unwrap_or(&path);
            match path.strip_prefix(r"UNC\") {
                Some(rest) => format!(r"\\{rest}").to_ascii_lowercase(),
                None => path.to_ascii_lowercase(),
            }
        }
        normalize(actual) == normalize(&expected.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        Path::new(actual) == expected
    }
}

#[cfg(all(debug_assertions, windows))]
#[test]
fn node_windows_event_paths_accept_verbatim_prefixes() {
    let event = serde_json::json!({"p": r"D:\a\fixture\input.txt"});
    assert!(event_path_matches(
        &event,
        Path::new(r"\\?\D:\a\fixture\input.txt")
    ));
    assert!(!event_path_matches(
        &event,
        Path::new(r"\\?\D:\a\fixture\other.txt")
    ));
}

#[cfg(debug_assertions)]
fn events(fixture: &ShimFixture, argv: &[&str], extra: &[(&str, &str)]) -> Vec<Value> {
    let mut env = NODE_ENV.to_vec();
    env.extend_from_slice(extra);
    fixture.events(argv, &env)
}

#[cfg(debug_assertions)]
#[test]
fn node_loads() {
    let Some(node) = node() else { return };
    let fixture = ShimFixture::new("node-loads");
    fixture.write(
        "lifecycle.cjs",
        include_str!("fixtures/shim/node/lifecycle.cjs"),
    );
    let argv = [node.to_str().unwrap(), "lifecycle.cjs"];
    let records = events(&fixture, &argv, &[]);
    let hellos: Vec<_> = records
        .iter()
        .filter(|event| event["t"] == "hello" && event["rt"] == "node")
        .collect();
    assert!(
        hellos.len() >= 4,
        "root, child, grandchild and worker need independent streams: {records:?}"
    );
    let instances: std::collections::HashSet<_> = hellos
        .iter()
        .map(|event| {
            (
                event["pid"].as_u64().unwrap(),
                event["inst"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(instances.len(), hellos.len(), "{hellos:?}");
    assert!(
        hellos.iter().any(|first| hellos
            .iter()
            .any(|other| first["pid"] == other["pid"] && first["inst"] != other["inst"])),
        "worker must have its own stream: {hellos:?}"
    );
    for name in [
        "GITHUB_CHILD_PROBE",
        "GITHUB_GRANDCHILD_PROBE",
        "GITHUB_WORKER_PROBE",
    ] {
        assert!(
            records
                .iter()
                .any(|event| event["t"] == "env" && event["op"] == "get" && event["name"] == name),
            "missing {name}: {records:?}"
        );
    }
    assert!(
        records.iter().any(|event| event["t"] == "spawn"),
        "{records:?}"
    );
}

#[cfg(debug_assertions)]
fn check_node_read_recorded_and_esm_exports(recording: bool) {
    let Some(node) = node() else { return };
    let fixture = ShimFixture::new("node-read-esm");
    fixture.write("input.txt", "read by ESM\n");
    fixture.write("main.mjs", "import { readFileSync } from 'node:fs';\nconsole.log(readFileSync('input.txt', 'utf8').trim());\n");
    let argv = [node.to_str().unwrap(), "main.mjs"];
    let records = events(&fixture, &argv, &[]);
    let input = fixture.root.join("input.txt");
    assert!(
        records.iter().any(|event| event["t"] == "file"
            && event["op"] == "open"
            && event_path_matches(event, &input)
            && event["ok"] == true),
        "{records:?}"
    );
    if !recording || !tracer() {
        return;
    }
    let first = success(&fixture.run(&argv, &NODE_ENV));
    assert!(
        first.contains("read by ESM") && first.contains("stoop: recorded"),
        "{first}"
    );
    let proof: Value =
        serde_json::from_slice(&std::fs::read(fixture.store.join("proofs/shim.json")).unwrap())
            .unwrap();
    assert!(
        proof["proofs"][0]["inputs"]
            .to_string()
            .contains("input.txt"),
        "{proof}"
    );
    fixture.write("input.txt", "changed\n");
    let explanation = fixture.explain(&argv, &NODE_ENV);
    assert!(
        explanation.contains("would run") && explanation.contains("input.txt"),
        "{explanation}"
    );
}

#[cfg(debug_assertions)]
#[test]
fn node_read_esm_events() {
    check_node_read_recorded_and_esm_exports(false);
}

#[cfg(debug_assertions)]
#[test]
#[ignore = "removed in Z2"]
fn node_read_recorded_and_esm_exports() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    check_node_read_recorded_and_esm_exports(true);
}

#[cfg(debug_assertions)]
fn check_node_dynamic_env_diagnostic_and_recording(recording: bool) {
    let Some(node) = node() else { return };
    let fixture = ShimFixture::new("node-dynamic-env");
    fixture.write("dynamic.cjs", DYNAMIC);
    let argv = [node.to_str().unwrap(), "dynamic.cjs"];
    let records = events(&fixture, &argv, &[]);
    assert!(
        records.iter().any(|event| event["t"] == "env"
            && event["op"] == "get"
            && event["name"] == "GITHUB_STOOP_PROBE"),
        "{records:?}"
    );
    if !recording {
        return;
    }
    if !tracer() {
        let output = success(&fixture.run(&argv, &NODE_ENV));
        assert!(
            output.contains("GITHUB_STOOP_PROBE")
                && !fixture.store.join("proofs/shim.json").exists(),
            "{output}"
        );
        return;
    }
    let first = success(&fixture.run(&argv, &NODE_ENV));
    assert!(
        first.contains("DYNAMIC=<unset>") && first.contains("stoop: recorded"),
        "{first}"
    );
    let mut changed = NODE_ENV.to_vec();
    changed.push(("GITHUB_STOOP_PROBE", "changed"));
    let explanation = fixture.explain(&argv, &changed);
    assert!(
        explanation.contains("would run")
            && explanation.contains("GITHUB_STOOP_PROBE")
            && explanation.contains("read through the node hook"),
        "{explanation}"
    );
    let disabled = ShimFixture::new("node-dynamic-disabled");
    disabled.write("dynamic.cjs", DYNAMIC);
    let first = success(&disabled.run(&argv, &[("STOOP_SHIMS", "0")]));
    assert!(first.contains("stoop: recorded"), "{first}");
    let explanation = disabled.explain(
        &argv,
        &[("STOOP_SHIMS", "0"), ("GITHUB_STOOP_PROBE", "changed")],
    );
    assert!(explanation.contains("skip"), "{explanation}");
}

#[cfg(debug_assertions)]
#[test]
fn node_dynamic_env_events() {
    check_node_dynamic_env_diagnostic_and_recording(false);
}

#[cfg(debug_assertions)]
#[test]
#[ignore = "removed in Z2"]
fn node_dynamic_env_diagnostic_and_recording() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    check_node_dynamic_env_diagnostic_and_recording(true);
}

#[cfg(debug_assertions)]
#[test]
#[ignore = "removed in Z2"]
fn node_enabling_hook_must_not_reuse_uninstrumented_proof() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let Some(node) = node() else { return };
    if !tracer() {
        return;
    }
    let fixture = ShimFixture::new("node-enable-after-uninstrumented");
    fixture.write("dynamic.cjs", DYNAMIC);
    let argv = [node.to_str().unwrap(), "dynamic.cjs"];
    let before = success(&fixture.run(
        &argv,
        &[("STOOP_SHIMS", "0"), ("GITHUB_STOOP_PROBE", "one")],
    ));
    assert!(before.contains("stoop: recorded"), "{before}");
    let enabled = success(&fixture.run(
        &argv,
        &[("STOOP_SHIMS", "node"), ("GITHUB_STOOP_PROBE", "one")],
    ));
    assert!(
        enabled.contains("stoop: recorded")
            && enabled.contains("runtime hooks: node")
            && !enabled.contains("stoop: skip"),
        "{enabled}"
    );
    let changed = fixture.explain(
        &argv,
        &[("STOOP_SHIMS", "node"), ("GITHUB_STOOP_PROBE", "two")],
    );
    assert!(
        changed.contains("would run")
            && changed.contains("GITHUB_STOOP_PROBE")
            && changed.contains("read through the node hook"),
        "{changed}"
    );
}

#[cfg(debug_assertions)]
#[test]
#[ignore = "removed in Z2"]
fn node_spec_end_to_end_steps_one_to_three() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let Some(node) = node() else { return };
    let argv = [node.to_str().unwrap(), "read.mjs"];
    let fixture = ShimFixture::new("node-spec-e2e");
    fixture.write("input.txt", "fixture input\n");
    fixture.write("read.mjs", include_str!("fixtures/shim/node/e2e.mjs"));
    let mut before = NODE_ENV.to_vec();
    before.push(("GITHUB_STOOP_E2E", "1"));
    if !tracer() {
        let diagnostic = success(&fixture.run(&argv, &before));
        assert!(
            diagnostic.contains("INPUT=fixture input")
                && diagnostic.contains("VALUE=1")
                && diagnostic.contains("GITHUB_STOOP_E2E"),
            "{diagnostic}"
        );
        assert!(
            !fixture.store.join("proofs/shim.json").exists(),
            "{diagnostic}"
        );
        println!("E2E diagnostic without a recording tracer: {diagnostic}");
        return;
    }
    let first = success(&fixture.run(&argv, &before));
    assert!(
        first.contains("INPUT=fixture input")
            && first.contains("VALUE=1")
            && first.contains("stoop: recorded")
            && first.contains("runtime hooks: node"),
        "{first}"
    );
    println!("E2E step 1: {first}");
    let mut after = NODE_ENV.to_vec();
    after.push(("GITHUB_STOOP_E2E", "2"));
    let explanation = fixture.explain(&argv, &after);
    assert!(
        explanation.contains("would run")
            && explanation.contains("GITHUB_STOOP_E2E")
            && explanation.contains("read through the node hook"),
        "{explanation}"
    );
    println!("E2E step 2: {explanation}");
    let disabled = ShimFixture::new("node-spec-e2e-disabled");
    disabled.write("input.txt", "fixture input\n");
    disabled.write("read.mjs", include_str!("fixtures/shim/node/e2e.mjs"));
    let baseline =
        success(&disabled.run(&argv, &[("STOOP_SHIMS", "0"), ("GITHUB_STOOP_E2E", "1")]));
    assert!(baseline.contains("stoop: recorded"), "{baseline}");
    let skip = disabled.explain(&argv, &[("STOOP_SHIMS", "0"), ("GITHUB_STOOP_E2E", "2")]);
    assert!(skip.contains("skip"), "{skip}");
    println!("E2E step 3: {skip}");
}

#[cfg(debug_assertions)]
fn check_node_enum_and_spawn_suppression(recording: bool) {
    let Some(node) = node() else { return };
    let enumerating = ShimFixture::new("node-enum");
    enumerating.write(
        "main.cjs",
        "console.log(Object.keys(process.env).length);\n",
    );
    let argv = [node.to_str().unwrap(), "main.cjs"];
    let records = events(&enumerating, &argv, &[]);
    assert!(
        records
            .iter()
            .any(|event| event["t"] == "env" && event["op"] == "enum"),
        "{records:?}"
    );
    let spawning = ShimFixture::new("node-spawn-no-enum");
    spawning.write("main.cjs", "const cp = require('node:child_process'); const p = cp.spawnSync(process.execPath, ['-e', '0']); if (p.status !== 0) process.exit(1);\n");
    let records = events(
        &spawning,
        &argv,
        &[("GITHUB_STOOP_SPAWN_ONLY", "unread-value")],
    );
    assert!(
        !records
            .iter()
            .any(|event| event["t"] == "env" && event["op"] == "enum"),
        "ordinary spawn enumerated the environment: {records:?}"
    );
    assert!(
        !records
            .iter()
            .any(|event| event["t"] == "env" && event["name"] == "GITHUB_STOOP_SPAWN_ONLY"),
        "spawn turned an inherited value into a read: {records:?}"
    );
    if recording && tracer() {
        for (fixture, should_run) in [(&enumerating, true), (&spawning, false)] {
            let mut before = NODE_ENV.to_vec();
            before.push(("GITHUB_STOOP_SPAWN_ONLY", "before"));
            let first = success(&fixture.run(&argv, &before));
            assert!(first.contains("stoop: recorded"), "{first}");
            let mut after = NODE_ENV.to_vec();
            after.push(("GITHUB_STOOP_SPAWN_ONLY", "after"));
            let explanation = fixture.explain(&argv, &after);
            if should_run {
                assert!(explanation.contains("would run"), "{explanation}");
            } else {
                assert!(explanation.contains("skip"), "{explanation}");
            }
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn node_enum_and_spawn_events() {
    check_node_enum_and_spawn_suppression(false);
}

#[cfg(debug_assertions)]
#[test]
#[ignore = "removed in Z2"]
fn node_enum_and_spawn_suppression() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    check_node_enum_and_spawn_suppression(true);
}

#[cfg(debug_assertions)]
#[test]
fn node_spawn_does_not_hide_user_getters() {
    let Some(node) = node() else { return };
    for (label, source, expected_op) in [
        ("options-get", "const options = { get env() { void process.env['GITHUB_' + 'SPAWN_GETTER']; return {}; } }; require('node:child_process').spawnSync(process.execPath, ['-e', '0'], options);\n", "get"),
        ("options-enum", "const options = { get env() { Object.keys(process.env); return {}; } }; require('node:child_process').spawnSync(process.execPath, ['-e', '0'], options);\n", "enum"),
        ("argument-get", "const args = ['-e', '0']; Object.defineProperty(args, '0', { get() { void process.env['GITHUB_' + 'SPAWN_GETTER']; return '-e'; } }); require('node:child_process').spawnSync(process.execPath, args);\n", "get"),
    ] {
        let fixture = ShimFixture::new(label);
        fixture.write("main.cjs", source);
        let records = events(&fixture, &[node.to_str().unwrap(), "main.cjs"], &[]);
        assert!(records.iter().any(|event| event["t"] == "env" && event["op"] == expected_op
            && (expected_op == "enum" || event["name"] == "GITHUB_SPAWN_GETTER")),
            "{label}: user getter read was suppressed: {records:?}");
    }
}

#[cfg(debug_assertions)]
#[test]
fn node_exec_does_not_log_shell_command_contents() {
    let Some(node) = node() else { return };
    let fixture = ShimFixture::new("node-exec-redaction");
    fixture.write("main.cjs", "require('node:child_process').exec('echo SYNTHETIC_SHELL_SECRET', error => { if (error) process.exitCode = 1; });\n");
    let records = events(&fixture, &[node.to_str().unwrap(), "main.cjs"], &[]);
    assert!(
        records.iter().any(|event| event["t"] == "spawn"),
        "{records:?}"
    );
    assert!(
        !serde_json::to_string(&records)
            .unwrap()
            .contains("SYNTHETIC_SHELL_SECRET"),
        "{records:?}"
    );
}

#[cfg(all(debug_assertions, unix, feature = "fault-injection"))]
#[test]
fn node_tracer_miss_refuses() {
    let Some(node) = node() else { return };
    if !tracer() {
        return;
    }
    for (name, shims, refuse) in [
        ("node-tracer-miss", "node", true),
        ("node-tracer-miss-disabled", "0", false),
    ] {
        let fixture = ShimFixture::new(name);
        fixture.write("input.txt", "read through fs\n");
        fixture.write(
            "main.cjs",
            "console.log(require('node:fs').readFileSync('input.txt', 'utf8'));\n",
        );
        let argv = [node.to_str().unwrap(), "main.cjs"];
        let input = fixture.root.join("input.txt");
        let output = success(&fixture.run(
            &argv,
            &[
                ("STOOP_SHIMS", shims),
                ("STOOP_TEST_TRACE_DROP", input.to_str().unwrap()),
            ],
        ));
        if refuse {
            assert!(
                output.contains("not recorded")
                    && output.contains("node hook saw")
                    && output.contains("input.txt"),
                "{output}"
            );
        } else {
            assert!(output.contains("stoop: recorded"), "{output}");
        }
    }
}

#[cfg(all(debug_assertions, unix))]
#[test]
#[ignore = "removed in Z2"]
fn node_bypass_covered_by_tracer() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let Some(node) = node() else { return };
    let fixture = ShimFixture::new("node-child-native-read");
    fixture.write("input.txt", "read by native child\n");
    fixture.write("main.cjs", "const p = require('node:child_process').spawnSync('/bin/cat', ['input.txt'], {stdio:'inherit'}); if (p.status !== 0) process.exit(1);\n");
    let argv = [node.to_str().unwrap(), "main.cjs"];
    let records = events(&fixture, &argv, &[]);
    let input = fixture.root.join("input.txt");
    assert!(
        !records
            .iter()
            .any(|event| event["t"] == "file" && event_path_matches(event, &input)),
        "the Node hook should not see the child's native read: {records:?}"
    );
    if !tracer() {
        return;
    }
    let output = success(&fixture.run(&argv, &NODE_ENV));
    assert!(output.contains("stoop: recorded"), "{output}");
    let proof: Value =
        serde_json::from_slice(&std::fs::read(fixture.store.join("proofs/shim.json")).unwrap())
            .unwrap();
    assert!(
        proof["proofs"][0]["inputs"]
            .to_string()
            .contains("input.txt"),
        "{proof}"
    );
}

fn hook_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("shims/node/hook.cjs")
}

fn node_option_path(path: &Path) -> String {
    let text = path.to_string_lossy();
    #[cfg(windows)]
    {
        if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
            return format!("//{}", rest.replace('\\', "/"));
        }
        if let Some(rest) = text.strip_prefix(r"\\?\") {
            return rest.replace('\\', "/");
        }
    }
    text.replace('\\', "/")
}

#[cfg(debug_assertions)]
fn node_file_url(node: &Path, path: &Path) -> String {
    let output = Command::new(node)
        .env_remove("NODE_OPTIONS")
        .args([
            "-e",
            "process.stdout.write(require('node:url').pathToFileURL(process.argv[1]).href)",
        ])
        .arg(node_option_path(path))
        .output()
        .expect("convert Node preload path to file URL");
    assert!(output.status.success(), "{}", text(&output));
    String::from_utf8(output.stdout).unwrap()
}

fn run_direct(
    node: &Path,
    root: &Path,
    event_dir: Option<&Path>,
    fault: bool,
    injected: bool,
) -> Output {
    let mut command = Command::new(node);
    command
        .current_dir(root)
        .arg("main.cjs")
        .env_remove("NODE_OPTIONS")
        .env_remove("STOOP_SHIM_EVENTS")
        .env_remove("STOOP_SHIM_RUN")
        .env_remove("STOOP_SHIM_FAULT");
    if injected {
        let path = node_option_path(&hook_path());
        command.env("NODE_OPTIONS", format!("--require \"{path}\""));
        command.env("STOOP_SHIM_RUN", "direct-test-token");
        if let Some(event_dir) = event_dir {
            command.env("STOOP_SHIM_EVENTS", event_dir);
        }
        if fault {
            command.env("STOOP_SHIM_FAULT", "node");
        }
    }
    command.output().expect("run Node directly")
}

fn node_option_available(node: &Path, option: &str) -> bool {
    let output = Command::new(node)
        .env_remove("NODE_OPTIONS")
        .arg("--help")
        .output()
        .expect("inspect Node options");
    String::from_utf8_lossy(&output.stdout).contains(option)
}

fn run_node_with_flags(
    node: &Path,
    root: &Path,
    flags: &[String],
    event_dir: Option<&Path>,
) -> Output {
    let mut command = Command::new(node);
    command
        .current_dir(root)
        .args(flags)
        .env_remove("NODE_OPTIONS")
        .env_remove("STOOP_SHIM_EVENTS")
        .env_remove("STOOP_SHIM_RUN")
        .env_remove("STOOP_SHIM_FAULT");
    if let Some(event_dir) = event_dir {
        let path = node_option_path(&hook_path());
        command
            .env("NODE_OPTIONS", format!("--require \"{path}\""))
            .env("STOOP_SHIM_EVENTS", event_dir)
            .env("STOOP_SHIM_RUN", "direct-test-token");
    }
    command.output().expect("run Node with flags")
}

fn private_dir(path: &Path) {
    std::fs::create_dir(path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}

const TRANSPARENCY: &str = r#"
const fs = require('node:fs');
const { promisify } = require('node:util');
(async () => {
  console.log(fs.readFileSync('input.txt', 'utf8').trim());
  console.log('exists=' + await promisify(fs.exists)('input.txt'));
  console.log('native=' + typeof fs.realpathSync.native);
  console.log('readFile=' + fs.readFile.name + ':' + fs.readFile.length);
  process.env.STOOP_NODE_WRITE_TEST = '123';
  console.log('env=' + process.env.STOOP_NODE_WRITE_TEST);
  delete process.env.STOOP_NODE_WRITE_TEST;
  try { fs.readFileSync('missing-file'); } catch (error) { console.log('error=' + error.code); }
  console.error('stderr preserved');
  process.exitCode = 7;
})().catch(error => { console.error(error); process.exitCode = 9; });
"#;

#[test]
fn node_transparent_output_exceptions_and_properties() {
    let Some(node) = node() else { return };
    let fixture = ShimFixture::new("node-transparent");
    fixture.write("main.cjs", TRANSPARENCY);
    fixture.write("input.txt", "original output\n");
    let event_dir = fixture.root.join("events");
    private_dir(&event_dir);
    let baseline = run_direct(&node, &fixture.root, None, false, false);
    let injected = run_direct(&node, &fixture.root, Some(&event_dir), false, true);
    assert_eq!(baseline.status.code(), Some(7));
    assert_eq!(
        injected.status.code(),
        baseline.status.code(),
        "{}",
        text(&injected)
    );
    assert_eq!(injected.stdout, baseline.stdout, "{}", text(&injected));
    assert_eq!(injected.stderr, baseline.stderr, "{}", text(&injected));
}

#[test]
#[ignore = "default-on transparency gate: injected values are observable (#239)"]
fn node_transparent_when_program_reads_injection_environment() {
    let Some(node) = node() else { return };
    let fixture = ShimFixture::new("node-visible-env");
    fixture.write("main.cjs", "console.log(JSON.stringify({options: process.env.NODE_OPTIONS || null, events: !!process.env.STOOP_SHIM_EVENTS, run: !!process.env.STOOP_SHIM_RUN}));\n");
    let event_dir = fixture.root.join("events");
    private_dir(&event_dir);
    let baseline = run_direct(&node, &fixture.root, None, false, false);
    let injected = run_direct(&node, &fixture.root, Some(&event_dir), false, true);
    assert_eq!(injected.status.code(), baseline.status.code());
    assert_eq!(
        injected.stdout,
        baseline.stdout,
        "baseline: {} hooked: {}",
        text(&baseline),
        text(&injected)
    );
    assert_eq!(injected.stderr, baseline.stderr);
}

#[test]
fn node_injection_environment_is_observable() {
    let Some(node) = node() else { return };
    let fixture = ShimFixture::new("node-visible-env-observed");
    fixture.write("main.cjs", "console.log(JSON.stringify({options: process.env.NODE_OPTIONS || null, events: !!process.env.STOOP_SHIM_EVENTS, run: !!process.env.STOOP_SHIM_RUN}));\n");
    let event_dir = fixture.root.join("events");
    private_dir(&event_dir);
    let baseline = run_direct(&node, &fixture.root, None, false, false);
    let injected = run_direct(&node, &fixture.root, Some(&event_dir), false, true);
    assert!(baseline.status.success(), "{}", text(&baseline));
    assert!(injected.status.success(), "{}", text(&injected));
    assert_eq!(injected.stderr, baseline.stderr);
    let before: Value = serde_json::from_slice(&baseline.stdout).unwrap();
    let after: Value = serde_json::from_slice(&injected.stdout).unwrap();
    assert!(
        before["options"].is_null() && before["events"] == false && before["run"] == false,
        "{before}"
    );
    assert!(
        after["options"]
            .as_str()
            .is_some_and(|options| options.contains("hook.cjs"))
            && after["events"] == true
            && after["run"] == true,
        "{after}"
    );
}

#[test]
fn node_proxy_changes_structured_clone_behavior() {
    let Some(node) = node() else { return };
    let fixture = ShimFixture::new("node-clone-limit");
    fixture.write("main.cjs", "try { structuredClone(process.env); console.log('cloned'); } catch (error) { console.log(error.name); }\n");
    let event_dir = fixture.root.join("events");
    private_dir(&event_dir);
    let baseline = run_direct(&node, &fixture.root, None, false, false);
    let injected = run_direct(&node, &fixture.root, Some(&event_dir), false, true);
    assert_eq!(success(&baseline).trim(), "cloned");
    assert_eq!(success(&injected).trim(), "DataCloneError");
}

#[cfg(debug_assertions)]
#[test]
fn node_inspect_of_environment_bypasses_proxy_observation() {
    let Some(node) = node() else { return };
    let fixture = ShimFixture::new("node-inspect-limit");
    fixture.write("main.cjs", "if (!require('node:util').inspect(process.env).includes('GITHUB_NODE_INSPECTION')) process.exitCode = 1;\n");
    let records = events(
        &fixture,
        &[node.to_str().unwrap(), "main.cjs"],
        &[("GITHUB_NODE_INSPECTION", "probe")],
    );
    assert!(
        !records.iter().any(|event| event["t"] == "env"
            && (event["op"] == "enum" || event["name"] == "GITHUB_NODE_INSPECTION")),
        "{records:?}"
    );
}

#[test]
fn node_env_file_preload_is_displaced_by_injection() {
    let Some(node) = node() else { return };
    if !node_option_available(&node, "--env-file=") {
        eprintln!("Node has no --env-file support");
        return;
    }
    let fixture = ShimFixture::new("node-env-file-limit");
    fixture.write("preload.cjs", "console.log('USER_PRELOAD');\n");
    fixture.write("main.cjs", "console.log('MAIN');\n");
    let preload = node_option_path(&fixture.root.join("preload.cjs"));
    fixture.write(
        "settings.env",
        &format!("NODE_OPTIONS='--require \"{preload}\"'\n"),
    );
    let event_dir = fixture.root.join("events");
    private_dir(&event_dir);
    let flags = [
        format!(
            "--env-file={}",
            node_option_path(&fixture.root.join("settings.env"))
        ),
        "main.cjs".into(),
    ];
    let before = success(&run_node_with_flags(&node, &fixture.root, &flags, None));
    let after = success(&run_node_with_flags(
        &node,
        &fixture.root,
        &flags,
        Some(&event_dir),
    ));
    assert!(
        before.contains("USER_PRELOAD") && before.contains("MAIN"),
        "{before}"
    );
    assert!(
        !after.contains("USER_PRELOAD") && after.contains("MAIN"),
        "{after}"
    );
}

#[test]
fn node_permission_model_observes_injected_preload() {
    let Some(node) = node() else { return };
    if !node_option_available(&node, "--permission ") {
        eprintln!("Node has no permission model flag");
        return;
    }
    let fixture = ShimFixture::new("node-permission-limit");
    let event_dir = fixture.root.join("events");
    private_dir(&event_dir);
    let flags = [
        "--permission".into(),
        format!("--allow-fs-read={}", node_option_path(&fixture.root)),
        format!("--allow-fs-write={}", node_option_path(&fixture.root)),
        "-e".into(),
        "console.log(process.permission.has('fs.read', process.argv[1]))".into(),
        hook_path().to_string_lossy().into_owned(),
    ];
    let baseline = run_node_with_flags(&node, &fixture.root, &flags, None);
    assert_eq!(success(&baseline).trim(), "false");
    let injected = run_node_with_flags(&node, &fixture.root, &flags, Some(&event_dir));
    if injected.status.success() {
        assert_eq!(
            String::from_utf8_lossy(&injected.stdout).trim(),
            "true",
            "{}",
            text(&injected)
        );
    } else {
        assert!(
            text(&injected).contains("ERR_ACCESS_DENIED"),
            "{}",
            text(&injected)
        );
    }
}

#[test]
fn node_inert_on_invalid_session_and_fault() {
    let Some(node) = node() else { return };
    let fixture = ShimFixture::new("node-inert");
    fixture.write("main.cjs", TRANSPARENCY);
    fixture.write("input.txt", "original output\n");
    let baseline = run_direct(&node, &fixture.root, None, false, false);
    let missing = fixture.root.join("missing-events");
    let good = fixture.root.join("valid-events");
    private_dir(&good);
    let cases = vec![
        (None, false),
        (Some(missing.as_path()), false),
        (Some(good.as_path()), true),
    ];
    #[cfg(unix)]
    let bad = {
        use std::os::unix::fs::PermissionsExt;
        let path = fixture.root.join("unsafe-events");
        private_dir(&path);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    };
    #[cfg(unix)]
    let cases = {
        let mut cases = cases;
        cases.push((Some(bad.as_path()), false));
        cases
    };
    for (dir, fault) in cases {
        let actual = run_direct(&node, &fixture.root, dir, fault, true);
        assert_eq!(
            actual.status.code(),
            baseline.status.code(),
            "{}",
            text(&actual)
        );
        assert_eq!(actual.stdout, baseline.stdout, "{}", text(&actual));
        assert_eq!(actual.stderr, baseline.stderr, "{}", text(&actual));
    }
    let contents = std::fs::read_dir(&good)
        .unwrap()
        .map(|entry| std::fs::read_to_string(entry.unwrap().path()).unwrap())
        .collect::<String>();
    assert!(contents.contains("\"t\":\"fault\""), "{contents}");
    #[cfg(unix)]
    assert_eq!(std::fs::read_dir(bad).unwrap().count(), 0);
}

#[cfg(debug_assertions)]
#[test]
fn node_injected_fault_refuses_recording() {
    let Some(node) = node() else { return };
    let fixture = ShimFixture::new("node-injected-fault");
    fixture.write("fault.cjs", "console.log('fault fixture');\n");
    let argv = [node.to_str().unwrap(), "fault.cjs"];
    let actual = fixture.run(
        &argv,
        &[
            ("STOOP_SHIMS", "node"),
            ("STOOP_SHIM_DIAGNOSTIC", "1"),
            ("STOOP_SHIM_FAULT", "node"),
        ],
    );
    let rendered = text(&actual);
    assert!(
        rendered.contains("fault: injected node hook failure"),
        "{rendered}"
    );
    assert!(
        !fixture.store.join("proofs/shim.json").exists(),
        "{rendered}"
    );
}

#[cfg(debug_assertions)]
#[test]
fn node_file_apis_and_read_intent() {
    let Some(node) = node() else { return };
    let fixture = ShimFixture::new("node-file-apis");
    fixture.write("main.cjs", include_str!("fixtures/shim/node/file-apis.cjs"));
    let names = [
        "sync-read.txt",
        "sync-open.txt",
        "sync-stat.txt",
        "sync-lstat.txt",
        "sync-access.txt",
        "sync-exists.txt",
        "sync-realpath.txt",
        "sync-copy.txt",
        "callback-read.txt",
        "callback-open.txt",
        "callback-stat.txt",
        "callback-access.txt",
        "callback-exists.txt",
        "promise-read.txt",
        "promise-open.txt",
        "promise-copy.txt",
        "stream-read.txt",
    ];
    for name in names {
        fixture.write(name, "fixture\n");
    }
    for dir in ["sync-directory", "sync-opendir", "promise-directory"] {
        std::fs::create_dir(fixture.root.join(dir)).unwrap();
    }
    let argv = [node.to_str().unwrap(), "main.cjs"];
    let records = events(&fixture, &argv, &[]);
    for name in names
        .into_iter()
        .chain(["sync-directory", "sync-opendir", "promise-directory"])
    {
        let path = fixture.root.join(name);
        assert!(
            records.iter().any(|event| event["t"] == "file"
                && event_path_matches(event, &path)
                && event["ok"] == true),
            "missing {name}: {records:?}"
        );
    }
    for name in ["sync-missing.txt", "promise-missing.txt"] {
        let path = fixture.root.join(name);
        assert!(
            records.iter().any(|event| event["t"] == "file"
                && event["op"] == "stat"
                && event_path_matches(event, &path)
                && event["ok"] == false),
            "missing failed stat {name}: {records:?}"
        );
    }
    let write_only = fixture.root.join("write-only.txt");
    assert!(
        !records
            .iter()
            .any(|event| event["t"] == "file" && event_path_matches(event, &write_only)),
        "write-only open was recorded as a read: {records:?}"
    );
}

#[cfg(debug_assertions)]
fn edge_fixture(case: &str) -> ShimFixture {
    let fixture = ShimFixture::new(case);
    fixture.write("input.txt", "input");
    fixture.write("other.txt", "other");
    fixture.write(
        "main.cjs",
        &format!(
            "process.argv[2] = {case:?};\n{}",
            include_str!("fixtures/shim/node/edge-cases.cjs")
        ),
    );
    fixture
}

#[cfg(debug_assertions)]
fn edge_events(node: &Path, fixture: &ShimFixture) -> Vec<Value> {
    events(fixture, &[node.to_str().unwrap(), "main.cjs"], &[])
}

#[cfg(debug_assertions)]
fn edge_compare(case: &str) {
    let Some(node) = node() else { return };
    let fixture = edge_fixture(case);
    let event_dir = fixture.root.join("events");
    private_dir(&event_dir);
    let before = run_direct(&node, &fixture.root, None, false, false);
    let after = run_direct(&node, &fixture.root, Some(&event_dir), false, true);
    assert_eq!(before.status.code(), Some(0), "baseline: {}", text(&before));
    assert_eq!(
        after.status.code(),
        before.status.code(),
        "hook: {}",
        text(&after)
    );
    assert_eq!(after.stdout, before.stdout, "hook: {}", text(&after));
    assert_eq!(after.stderr, before.stderr, "hook: {}", text(&after));
}

#[cfg(debug_assertions)]
#[test]
fn node_fs_edge_uint8_path() {
    let Some(node) = node() else { return };
    let fixture = edge_fixture("uint8");
    let records = edge_events(&node, &fixture);
    let input = fixture.root.join("input.txt");
    assert!(
        records.iter().any(|event| event["t"] == "file"
            && event_path_matches(event, &input)
            && event["ok"] == true),
        "{records:?}"
    );
}

#[cfg(all(debug_assertions, unix))]
#[test]
fn node_fs_edge_escaped_unicode_path() {
    let Some(node) = node() else { return };
    let fixture = ShimFixture::new("node-escaped-path");
    let name = "quoted\"\n雪.txt";
    fixture.write(name, "content");
    fixture.write(
        "main.cjs",
        "require('node:fs').readFileSync('quoted\"\\n雪.txt');\n",
    );
    let records = events(&fixture, &[node.to_str().unwrap(), "main.cjs"], &[]);
    let input = fixture.root.join(name);
    assert!(
        records.iter().any(|event| event["t"] == "file"
            && event["op"] == "open"
            && event_path_matches(event, &input)
            && event["ok"] == true),
        "{records:?}"
    );
}

#[cfg(debug_assertions)]
#[test]
fn node_fs_edge_readfile_keeps_user_open_observations() {
    let Some(node) = node() else { return };
    let fixture = edge_fixture("readfile-user-open");
    let records = edge_events(&node, &fixture);
    let other = fixture.root.join("other.txt");
    assert!(
        records
            .iter()
            .any(|event| event["t"] == "env" && event["name"] == "GITHUB_READFILE_NESTED"),
        "{records:?}"
    );
    assert!(
        records
            .iter()
            .any(|event| event["t"] == "file" && event_path_matches(event, &other)),
        "{records:?}"
    );
}

#[cfg(all(debug_assertions, unix))]
#[test]
fn node_fs_edge_symlink_parent() {
    use std::os::unix::fs::symlink;
    let Some(node) = node() else { return };
    let fixture = edge_fixture("symlink");
    fixture.write("target/payload.txt", "target");
    std::fs::create_dir(fixture.root.join("target/inner")).unwrap();
    symlink("target/inner", fixture.root.join("link")).unwrap();
    let records = edge_events(&node, &fixture);
    let spelled = fixture.root.join("link/../payload.txt");
    assert!(
        records.iter().any(|event| event["t"] == "file"
            && event_path_matches(event, &spelled)
            && event["ok"] == true),
        "{records:?}"
    );
}

#[cfg(debug_assertions)]
#[test]
fn node_fs_edge_stateful_url_is_not_evaluated_twice() {
    edge_compare("url");
}

#[cfg(debug_assertions)]
#[test]
fn node_fs_edge_url_instance_check_does_not_run_user_code() {
    edge_compare("url-instanceof");
}

#[cfg(debug_assertions)]
#[test]
fn node_fs_edge_path_monkeypatch_does_not_run_for_observation() {
    edge_compare("path-monkey");
}

#[cfg(debug_assertions)]
#[test]
fn node_fs_edge_reflect_monkeypatch_does_not_run_for_observation() {
    edge_compare("reflect-monkey");
}

#[cfg(debug_assertions)]
#[test]
fn node_fs_edge_read_stream_preserves_custom_emit() {
    edge_compare("stream-custom");
}

#[cfg(debug_assertions)]
#[test]
fn node_fs_edge_read_stream_uses_open_time_cwd() {
    let Some(node) = node() else { return };
    let fixture = edge_fixture("stream-chdir");
    std::fs::create_dir(fixture.root.join("first")).unwrap();
    fixture.write("second/input.txt", "second");
    let records = edge_events(&node, &fixture);
    let wrong = fixture.root.join("first/input.txt");
    let right = fixture.root.join("second/input.txt");
    assert!(
        records.iter().any(|event| event["t"] == "file"
            && event_path_matches(event, &right)
            && event["ok"] == true),
        "{records:?}"
    );
    assert!(
        !records.iter().any(|event| event["t"] == "file"
            && event_path_matches(event, &wrong)
            && event["ok"] == true),
        "{records:?}"
    );
}

#[cfg(debug_assertions)]
#[test]
fn node_fs_edge_promise_then_override() {
    edge_compare("promise-then");
}

#[cfg(debug_assertions)]
#[test]
fn node_fs_edge_promise_species_override() {
    edge_compare("promise-species");
}

#[cfg(debug_assertions)]
#[test]
fn node_fs_edge_callback_overload() {
    let Some(node) = node() else { return };
    let fixture = edge_fixture("callback-overload");
    let records = edge_events(&node, &fixture);
    let input = fixture.root.join("input.txt");
    assert!(
        records.iter().any(|event| event["t"] == "file"
            && event_path_matches(event, &input)
            && event["ok"] == true),
        "{records:?}"
    );
}

#[cfg(debug_assertions)]
#[test]
fn node_fs_edge_accessor_write_flag_is_not_a_read() {
    let Some(node) = node() else { return };
    let fixture = edge_fixture("flags-write");
    let records = edge_events(&node, &fixture);
    let output = fixture.root.join("write-only.txt");
    assert!(
        !records
            .iter()
            .any(|event| event["t"] == "file" && event_path_matches(event, &output)),
        "{records:?}"
    );
}

#[cfg(debug_assertions)]
#[test]
fn node_fs_edge_promise_empty_flag_reads() {
    let Some(node) = node() else { return };
    let fixture = edge_fixture("flags-empty");
    let records = edge_events(&node, &fixture);
    let input = fixture.root.join("input.txt");
    assert!(
        records.iter().any(|event| event["t"] == "file"
            && event_path_matches(event, &input)
            && event["ok"] == true),
        "{records:?}"
    );
}

#[cfg(debug_assertions)]
#[test]
fn node_fs_edge_aborted_before_open_is_not_a_lookup() {
    let Some(node) = node() else { return };
    let fixture = edge_fixture("aborted");
    let records = edge_events(&node, &fixture);
    let input = fixture.root.join("aborted.txt");
    assert!(
        !records
            .iter()
            .any(|event| event["t"] == "file" && event_path_matches(event, &input)),
        "{records:?}"
    );
}

#[cfg(debug_assertions)]
#[test]
fn node_event_values_are_never_written_and_names_are_deduplicated() {
    let Some(node) = node() else { return };
    let fixture = ShimFixture::new("node-env-dedup");
    fixture.write("main.cjs", "const k = 'GITHUB_' + 'STOOP_SECRET'; for (let i = 0; i < 20; i++) void process.env[k]; console.log('done');\n");
    let argv = [node.to_str().unwrap(), "main.cjs"];
    let records = events(
        &fixture,
        &argv,
        &[("GITHUB_STOOP_SECRET", "a-value-not-for-telemetry")],
    );
    assert_eq!(
        records
            .iter()
            .filter(|event| event["t"] == "env"
                && event["op"] == "get"
                && event["name"] == "GITHUB_STOOP_SECRET")
            .count(),
        1,
        "{records:?}"
    );
    assert!(!serde_json::to_string(&records)
        .unwrap()
        .contains("a-value-not-for-telemetry"));
}

#[cfg(all(unix, debug_assertions))]
#[test]
fn node_unix_lowercase_shim_names_remain_relevant() {
    let Some(node) = node() else { return };
    let fixture = ShimFixture::new("node-lowercase-env");
    fixture.write("main.cjs", "void process.env[['stoop', 'shim_USER'].join('_')]; void process.env['']; void process.env['bad=name'];\n");
    let records = events(&fixture, &[node.to_str().unwrap(), "main.cjs"], &[]);
    assert!(
        records.iter().any(|event| event["t"] == "env"
            && event["op"] == "get"
            && event["name"] == "stoop_shim_USER"),
        "{records:?}"
    );
    assert!(
        !records.iter().any(
            |event| event["t"] == "env" && (event["name"] == "" || event["name"] == "bad=name")
        ),
        "{records:?}"
    );
}

#[cfg(debug_assertions)]
#[test]
fn node_precedes_user_require_import_and_loader() {
    let Some(node) = node() else { return };
    let fixture = ShimFixture::new("node-preload-order");
    fixture.write("input.txt", "preload input\n");
    fixture.write(
        "preload.cjs",
        include_str!("fixtures/shim/node/preload.cjs"),
    );
    fixture.write(
        "preload.mjs",
        include_str!("fixtures/shim/node/preload.mjs"),
    );
    fixture.write("loader.mjs", include_str!("fixtures/shim/node/loader.mjs"));
    fixture.write("main.mjs", "console.log('user-entry');\n");
    let options = format!(
        "--require \"{}\" --import \"{}\" --loader \"{}\"",
        node_option_path(&fixture.root.join("preload.cjs")),
        node_file_url(&node, &fixture.root.join("preload.mjs")),
        node_file_url(&node, &fixture.root.join("loader.mjs"))
    );
    let argv = [node.to_str().unwrap(), "main.mjs"];
    let records = events(&fixture, &argv, &[("NODE_OPTIONS", &options)]);
    for name in [
        "GITHUB_REQUIRE_PROBE",
        "GITHUB_IMPORT_PROBE",
        "GITHUB_LOADER_PROBE",
    ] {
        assert!(
            records
                .iter()
                .any(|event| event["t"] == "env" && event["name"] == name),
            "missing {name}: {records:?}"
        );
    }
    let input = fixture.root.join("input.txt");
    assert!(
        records
            .iter()
            .any(|event| event["t"] == "file" && event_path_matches(event, &input)),
        "{records:?}"
    );
}

#[cfg(debug_assertions)]
#[test]
fn node_env_limit_reports_lost_evidence() {
    let Some(node) = node() else { return };
    let fixture = ShimFixture::new("node-env-limit");
    fixture.write(
        "main.cjs",
        "for (let i = 0; i < 4200; i++) void process.env['READ_NAME_' + i];\n",
    );
    let argv = [node.to_str().unwrap(), "main.cjs"];
    let records = events(&fixture, &argv, &[]);
    assert!(
        records.iter().any(|event| event["t"] == "lost"),
        "{records:?}"
    );
    assert!(
        records.iter().filter(|event| event["t"] == "env").count() <= 4096 * 3,
        "{records:?}"
    );
}

#[cfg(debug_assertions)]
#[test]
fn node_event_lines_are_bounded_without_changing_program_output() {
    let Some(node) = node() else { return };
    let fixture = ShimFixture::new("node-event-line-limit");
    fixture.write(
        "main.cjs",
        "void process.env['a'.repeat(65000)]; void process.env['b'.repeat(66000)]; console.log('program-continued');\n",
    );
    let argv = [node.to_str().unwrap(), "main.cjs"];
    let records = events(&fixture, &argv, &[]);
    assert!(
        records.iter().any(|event| event["t"] == "env"
            && event["name"]
                .as_str()
                .is_some_and(|name| name.len() == 65000)),
        "bounded record missing"
    );
    assert!(
        records.iter().any(|event| event["t"] == "fault"),
        "oversized record did not fail closed"
    );
    let output = fixture.run(&argv, &NODE_ENV);
    assert!(
        output.status.success()
            && String::from_utf8_lossy(&output.stdout).contains("program-continued"),
        "{}",
        text(&output)
    );
}

#[cfg(all(debug_assertions, unix))]
#[test]
fn node_non_utf8_buffer_path_is_reported_as_raw() {
    use std::os::unix::ffi::OsStringExt;
    let Some(node) = node() else { return };
    let fixture = ShimFixture::new("node-raw-path");
    let filename = std::ffi::OsString::from_vec(b"raw-\xff".to_vec());
    if let Err(error) = std::fs::write(fixture.root.join(filename), b"raw") {
        assert!(
            cfg!(target_os = "macos") && error.raw_os_error() == Some(libc::EILSEQ),
            "{error}"
        );
    }
    fixture.write(
        "main.cjs",
        "try { require('node:fs').readFileSync(Buffer.from([114,97,119,45,255])); } catch (e) { if (e.code !== 'ENOENT' && e.code !== 'EILSEQ') throw e; }\n",
    );
    let argv = [node.to_str().unwrap(), "main.cjs"];
    let records = events(&fixture, &argv, &[]);
    assert!(
        records.iter().any(|event| event["t"] == "file"
            && event["op"] == "open"
            && event["px"]
                .as_str()
                .is_some_and(|path| path.ends_with("7261772dff"))),
        "{records:?}"
    );
    if tracer() {
        let output = success(&fixture.run(&argv, &NODE_ENV));
        assert!(
            output.contains("not recorded")
                && (output.contains("runtime hook evidence")
                    || output.contains("a traced path was not valid UTF-8")),
            "{output}"
        );
    }
}

#[cfg(unix)]
fn installed_tools() -> Option<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/shim/node/tooling");
    if root.join("node_modules/.bin/tsc").is_file()
        && root.join("node_modules/.bin/vitest").is_file()
    {
        Some(root)
    } else {
        assert!(
            std::env::var_os("STOOP_REQUIRE_SHIM_NODE").is_none(),
            "Node tool fixtures require npm ci"
        );
        eprintln!(
            "node tool fixtures skipped: run npm ci in {}",
            root.display()
        );
        None
    }
}

#[cfg(unix)]
fn install_tool_fixture(fixture: &ShimFixture, tools: &Path) {
    use std::os::unix::fs::symlink;
    for (name, contents) in [
        (
            "package.json",
            include_str!("fixtures/shim/node/tooling/package.json"),
        ),
        (
            "package-lock.json",
            include_str!("fixtures/shim/node/tooling/package-lock.json"),
        ),
        (
            "probe.cjs",
            include_str!("fixtures/shim/node/tooling/probe.cjs"),
        ),
        (
            "tsconfig.json",
            include_str!("fixtures/shim/node/tooling/tsconfig.json"),
        ),
        ("src.ts", include_str!("fixtures/shim/node/tooling/src.ts")),
        (
            "src.test.ts",
            include_str!("fixtures/shim/node/tooling/src.test.ts"),
        ),
        ("input.txt", "npm input\n"),
    ] {
        fixture.write(name, contents);
    }
    symlink(
        tools.join("node_modules"),
        fixture.root.join("node_modules"),
    )
    .unwrap();
}

#[cfg(unix)]
fn check_node_npm_run_inherits_the_preload(recording: bool) {
    let Some(npm) = require("node", "npm") else {
        return;
    };
    let Some(tools) = installed_tools() else {
        return;
    };
    let fixture = ShimFixture::new("node-npm-run");
    install_tool_fixture(&fixture, &tools);
    let cache = fixture.root.join(".npm-cache");
    let argv = [npm.to_str().unwrap(), "run", "probe"];
    let mut env = NODE_ENV.to_vec();
    env.extend([
        ("npm_config_cache", cache.to_str().unwrap()),
        ("npm_config_update_notifier", "false"),
    ]);
    let output = success(&fixture.run(&argv, &env));
    assert!(
        output.contains("NPM_PROBE=npm input") && output.contains("runtime hooks: node"),
        "{output}"
    );
    if recording && tracer() && !output.contains("stoop: recorded") {
        let mut doctor = support::stoop();
        common::clear_env(&mut doctor);
        let state = doctor
            .arg("doctor")
            .env("STOOP_SHIM_HOME", &fixture.home)
            .output()
            .expect("inspect shim install");
        panic!("{output}\npost-run shim install: {}", text(&state));
    }
}

#[cfg(unix)]
#[test]
fn node_npm_run_preload_output() {
    check_node_npm_run_inherits_the_preload(false);
}

#[cfg(unix)]
#[test]
#[cfg_attr(
    target_os = "macos",
    ignore = "macOS DTrace reports live processes (#250)"
)]
fn node_npm_run_inherits_the_preload() {
    check_node_npm_run_inherits_the_preload(true);
}

#[cfg(unix)]
fn typical_tool_still_skips(tool: &str) {
    let Some(npx) = require("node", "npx") else {
        return;
    };
    let Some(tools) = installed_tools() else {
        return;
    };
    let fixture = ShimFixture::new(tool);
    install_tool_fixture(&fixture, &tools);
    let cache = fixture.root.join(".npm-cache");
    let vitest = fixture.root.join("node_modules/.bin/vitest");
    let argv: Vec<&str> = if tool == "tsc" {
        vec![npx.to_str().unwrap(), "--no-install", "tsc", "--noEmit"]
    } else {
        vec![
            vitest.to_str().unwrap(),
            "run",
            "--pool=threads",
            "--maxWorkers=1",
        ]
    };
    let mut env = NODE_ENV.to_vec();
    env.extend([
        ("npm_config_cache", cache.to_str().unwrap()),
        ("npm_config_update_notifier", "false"),
        ("npm_config_offline", "true"),
    ]);
    #[cfg(debug_assertions)]
    {
        let observed = events(&fixture, &argv, &env);
        let enumerations = observed
            .iter()
            .filter(|event| event["t"] == "env" && event["op"] == "enum")
            .count();
        println!("{tool}: {enumerations} environment enumerations");
    }
    let first = success(&fixture.run(&argv, &env));
    assert!(first.contains("runtime hooks: node"), "{tool}: {first}");
    if !tracer() {
        return;
    }
    assert!(
        first.contains("stoop: recorded") && !first.contains("not recorded"),
        "{tool}: {first}"
    );
    env.extend([
        ("GITHUB_RUN_ID", "new-run-id"),
        ("GITHUB_SHA", "new-sha"),
        ("RUNNER_TEMP", "/tmp/new-runner-temp"),
    ]);
    let explanation = fixture.explain(&argv, &env);
    assert!(explanation.contains("skip"), "{tool}: {explanation}");
}

#[cfg(unix)]
#[test]
#[ignore = "default-on skip-rate gate: npm enumeration makes runner values relevant (#240)"]
fn node_tsc_typical_tool_still_skips() {
    typical_tool_still_skips("tsc");
}

#[cfg(unix)]
#[test]
#[ignore = "default-on skip-rate gate: Vite enumeration makes runner values relevant (#240)"]
fn node_vitest_typical_tool_still_skips() {
    typical_tool_still_skips("vitest");
}

#[cfg(all(unix, debug_assertions))]
fn observed_tool_enumeration(tool: &str, recording: bool) {
    let Some(npx) = require("node", "npx") else {
        return;
    };
    let Some(tools) = installed_tools() else {
        return;
    };
    for mode in ["node", "0"] {
        let fixture = ShimFixture::new(&format!("{tool}-{mode}-observed"));
        install_tool_fixture(&fixture, &tools);
        let cache = fixture.root.join(".npm-cache");
        let vitest = fixture.root.join("node_modules/.bin/vitest");
        let argv: Vec<&str> = if tool == "tsc" {
            vec![npx.to_str().unwrap(), "--no-install", "tsc", "--noEmit"]
        } else {
            vec![
                vitest.to_str().unwrap(),
                "run",
                "--pool=threads",
                "--maxWorkers=1",
            ]
        };
        let env = [
            ("STOOP_SHIMS", mode),
            ("STOOP_SHIM_DIAGNOSTIC", "1"),
            ("GITHUB_RUN_ID", "before"),
            ("npm_config_cache", cache.to_str().unwrap()),
            ("npm_config_update_notifier", "false"),
            ("npm_config_offline", "true"),
        ];
        if mode == "node" {
            let observed = fixture.events(&argv, &env);
            assert!(
                observed
                    .iter()
                    .any(|event| event["t"] == "env" && event["op"] == "enum"),
                "{tool} did not report the observed enumeration"
            );
        }
        if !recording {
            return;
        }
        let output = success(&fixture.run(&argv, &env));
        if !tracer() {
            continue;
        }
        assert!(
            output.contains("stoop: recorded") && !output.contains("not recorded"),
            "{tool}: {output}"
        );
        let mut changed = env.to_vec();
        changed.push(("GITHUB_RUN_ID", "after"));
        let explanation = fixture.explain(&argv, &changed);
        if mode == "node" {
            assert!(
                explanation.contains("would run") && explanation.contains("GITHUB_RUN_ID"),
                "{tool}: {explanation}"
            );
        } else {
            assert!(explanation.contains("skip"), "{tool}: {explanation}");
        }
    }
}

#[cfg(all(unix, debug_assertions))]
#[test]
fn node_tsc_enumeration_events() {
    observed_tool_enumeration("tsc", false);
}

#[cfg(all(unix, debug_assertions))]
#[test]
#[cfg_attr(
    target_os = "macos",
    ignore = "macOS DTrace reports live processes (#250)"
)]
fn node_tsc_enumeration_is_conservatively_relevant() {
    observed_tool_enumeration("tsc", true);
}

#[cfg(all(unix, debug_assertions))]
#[test]
fn node_vitest_enumeration_is_conservatively_relevant() {
    observed_tool_enumeration("vitest", false);
}

#[cfg(all(unix, debug_assertions))]
#[test]
#[ignore = "Vitest port-zero loopback recording needs core policy work (#245)"]
fn node_vitest_enumeration_recording() {
    observed_tool_enumeration("vitest", true);
}

#[cfg(all(debug_assertions, unix))]
fn check_node_yarn_pnp_preload_order(recording: bool) {
    let Some(node) = node() else { return };
    let Some(tools) = installed_tools() else {
        return;
    };
    let fixture = ShimFixture::new("node-yarn-pnp");
    for (name, contents) in [
        (
            "package.json",
            include_str!("fixtures/shim/node/pnp/package.json"),
        ),
        (
            "yarn.lock",
            include_str!("fixtures/shim/node/pnp/yarn.lock"),
        ),
        (
            ".yarnrc.yml",
            include_str!("fixtures/shim/node/pnp/.yarnrc.yml"),
        ),
        (
            "probe.cjs",
            include_str!("fixtures/shim/node/pnp/probe.cjs"),
        ),
    ] {
        fixture.write(name, contents);
    }
    let yarn = tools.join("node_modules/@yarnpkg/cli-dist/bin/yarn.js");
    let setup = Command::new(&node)
        .current_dir(&fixture.root)
        .arg(&yarn)
        .args(["install", "--immutable"])
        .env_remove("NODE_OPTIONS")
        .env("YARN_ENABLE_NETWORK", "1")
        .output()
        .expect("install cached Yarn fixture");
    assert!(setup.status.success(), "{}", text(&setup));
    let pnp = fixture.root.join(".pnp.cjs");
    assert!(pnp.is_file(), "Yarn did not create .pnp.cjs");
    let options = format!("--require \"{}\"", pnp.display());
    let argv = [node.to_str().unwrap(), "probe.cjs"];
    let records = events(&fixture, &argv, &[("NODE_OPTIONS", &options)]);
    assert!(
        records
            .iter()
            .any(|event| event["t"] == "hello" && event["rt"] == "node"),
        "{records:?}"
    );
    let mut env = NODE_ENV.to_vec();
    env.push(("NODE_OPTIONS", &options));
    let output = success(&fixture.run(&argv, &env));
    assert!(
        output.contains("PNP_PROBE=true")
            && output.contains("LOCAL_DATE=true")
            && !output.contains("runtime hook evidence:"),
        "{output}"
    );
    if recording && tracer() {
        #[cfg(target_os = "macos")]
        assert!(
            output.contains("not recorded")
                && output.contains("guard: thread guard: second syscall thread"),
            "{output}"
        );
        #[cfg(not(target_os = "macos"))]
        {
            assert!(output.contains("stoop: recorded"), "{output}");
            let second = success(&fixture.run(&argv, &env));
            assert!(
                second.contains("stoop: skip") && !second.contains("LOCAL_DATE="),
                "{second}"
            );
        }
    }
}

#[cfg(all(debug_assertions, unix))]
#[test]
fn node_yarn_pnp_preload_events() {
    check_node_yarn_pnp_preload_order(false);
}

#[cfg(all(debug_assertions, unix))]
#[test]
fn node_yarn_pnp_preload_order() {
    check_node_yarn_pnp_preload_order(true);
}

#[cfg(unix)]
#[test]
#[ignore = "measures 50 traced child startups and 10,000 distinct file reads"]
fn node_budget() {
    let Some(node) = node() else { return };
    if !tracer() {
        return;
    }
    let fixture = ShimFixture::new("node-budget");
    fixture.write(
        "startup.cjs",
        include_str!("fixtures/shim/node/startup-bench.cjs"),
    );
    fixture.write(
        "throughput.cjs",
        include_str!("fixtures/shim/node/throughput-bench.cjs"),
    );
    std::fs::create_dir(fixture.root.join("files")).unwrap();
    for index in 0..10_000 {
        std::fs::write(fixture.root.join("files").join(index.to_string()), b"x").unwrap();
    }
    let mut startup = Vec::new();
    let mut throughput = Vec::new();
    for mode in ["0", "node"] {
        let store = fixture
            .home
            .parent()
            .unwrap()
            .join(format!("budget-store-{mode}"));
        let env = [
            ("STOOP_SHIMS", mode),
            ("STOOP_STORE", store.to_str().unwrap()),
        ];
        let result = fixture.run(&[node.to_str().unwrap(), "startup.cjs"], &env);
        let rendered = success(&result);
        assert!(rendered.contains("stoop: recorded"), "{rendered}");
        let mut times: Vec<u64> = String::from_utf8_lossy(&result.stdout)
            .lines()
            .filter_map(|line| line.strip_prefix("STARTUP_NS="))
            .map(|value| value.parse().unwrap())
            .collect();
        assert_eq!(times.len(), 50, "{rendered}");
        times.sort_unstable();
        startup.push((times[24] + times[25]) as f64 / 2_000_000.0);
        let result = fixture.run(&[node.to_str().unwrap(), "throughput.cjs"], &env);
        let rendered = success(&result);
        assert!(rendered.contains("stoop: recorded"), "{rendered}");
        let elapsed: u64 = String::from_utf8_lossy(&result.stdout)
            .lines()
            .find_map(|line| line.strip_prefix("THROUGHPUT_NS="))
            .expect("throughput measurement")
            .parse()
            .unwrap();
        throughput.push(elapsed as f64);
    }
    let startup_delta = startup[1] - startup[0];
    let throughput_ratio = throughput[1] / throughput[0];
    println!(
        "node startup: baseline {:.3} ms, hook {:.3} ms, delta {:.3} ms (limit 20 ms)",
        startup[0], startup[1], startup_delta
    );
    println!(
        "node throughput: baseline {:.3} ms, hook {:.3} ms, ratio {:.3} (limit 1.15)",
        throughput[0] / 1_000_000.0,
        throughput[1] / 1_000_000.0,
        throughput_ratio
    );
    let mut doctor = support::stoop();
    common::clear_env(&mut doctor);
    let status = success(&doctor.arg("doctor").output().expect("run stoop doctor"));
    let defaults = status
        .lines()
        .find_map(|line| {
            line.split_once("runtime hooks enabled by default: ")
                .map(|(_, ids)| ids)
        })
        .expect("doctor reports default runtime hooks");
    let node_default = defaults.split(',').any(|id| id.trim() == "node");
    if node_default {
        assert!(
            startup_delta <= 20.0 && throughput_ratio <= 1.15,
            "Node is enabled by default but exceeds a runtime budget"
        );
    }
}

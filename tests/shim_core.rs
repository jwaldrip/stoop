//! End-to-end coverage of the debug-only fake runtime and the tracer boundary.
#![cfg(debug_assertions)]

mod common;
mod support;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod units_common;

use common::shim::{require, tracer, ShimFixture};
use std::path::PathBuf;
use std::process::Output;

fn python() -> Option<PathBuf> {
    require("fake", if cfg!(windows) { "python" } else { "python3" })
}

fn reference_emitter() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(if cfg!(windows) {
        "shims/protocol/emit.py"
    } else {
        "shims/protocol/emit.sh"
    })
}

fn output_text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn success(output: &Output) -> String {
    let text = output_text(output);
    assert!(output.status.success(), "{text}");
    text
}

fn traced_python() -> Option<PathBuf> {
    if !tracer() {
        #[cfg(not(windows))]
        assert!(
            std::env::var_os("STOOP_REQUIRE_SHIM_FAKE").is_none(),
            "STOOP_REQUIRE_SHIM_FAKE requires a recording tracer"
        );
        return None;
    }
    let python = python();
    assert!(
        python.is_some() || std::env::var_os("STOOP_REQUIRE_DTRACE").is_none(),
        "STOOP_REQUIRE_DTRACE also requires the fake emitter's Python"
    );
    python
}

const DYNAMIC_DRIVER: &str = r#"import os, subprocess, sys
name = 'GITHUB_' + 'STOOP_PROBE'
subprocess.run((['/bin/sh'] if os.name != 'nt' else [sys.executable]) + [sys.argv[1], 'env', 'get', name], check=True)
print('VALUE=' + os.environ.get(name, '<unset>'))
"#;

#[test]
fn fake_dynamic_environment_adds_an_unset_name_without_replacing_the_tracer() {
    let Some(python) = traced_python() else {
        return;
    };
    let python = python.to_str().unwrap();
    let emitter = reference_emitter();
    let emitter = emitter.to_str().unwrap();
    let fixture = ShimFixture::new("dynamic-env");
    fixture.write("driver.py", DYNAMIC_DRIVER);
    let argv = [python, "driver.py", emitter];

    let events = fixture.events(&argv, &[]);
    assert!(
        events
            .iter()
            .any(|event| event["t"] == "hello" && event["rt"] == "fake"),
        "{events:?}"
    );
    assert!(
        events.iter().any(|event| event["t"] == "env"
            && event["op"] == "get"
            && event["name"] == "GITHUB_STOOP_PROBE"),
        "{events:?}"
    );
    let first = fixture.run(&argv, &[]);
    let first_text = success(&first);
    assert!(first_text.contains("VALUE=<unset>"), "{first_text}");
    assert!(first_text.contains("stoop: recorded"), "{first_text}");
    assert!(
        first_text.contains("runtime hooks:") && first_text.contains("fake"),
        "{first_text}"
    );
    let explanation = fixture.explain(&argv, &[("GITHUB_STOOP_PROBE", "set later")]);
    assert!(
        explanation.contains("stoop: would run shim:")
            && explanation.contains("GITHUB_STOOP_PROBE")
            && explanation.contains("read through the fake hook"),
        "{explanation}"
    );
    assert!(explanation.contains("runtime hooks: fake"), "{explanation}");
    assert!(!explanation.contains("set later"), "{explanation}");
    let rerun = fixture.run(&argv, &[("GITHUB_STOOP_PROBE", "set later")]);
    let rerun_text = success(&rerun);
    assert!(rerun_text.contains("VALUE=set later"), "{rerun_text}");
    assert!(!rerun_text.contains("stoop: skip"), "{rerun_text}");

    let disabled = ShimFixture::new("dynamic-env-disabled");
    disabled.write("driver.py", DYNAMIC_DRIVER);
    let first = disabled.run(&argv, &[("STOOP_SHIMS", "0")]);
    let first_text = success(&first);
    assert!(
        first_text.contains("VALUE=<unset>") && first_text.contains("stoop: recorded"),
        "{first_text}"
    );
    let explanation = disabled.explain(
        &argv,
        &[("STOOP_SHIMS", "0"), ("GITHUB_STOOP_PROBE", "set later")],
    );
    assert!(explanation.contains("stoop: skip shim:"), "{explanation}");
    let skipped = disabled.run(
        &argv,
        &[("STOOP_SHIMS", "0"), ("GITHUB_STOOP_PROBE", "set later")],
    );
    let skipped_text = success(&skipped);
    assert!(skipped_text.contains("stoop: skip"), "{skipped_text}");
    assert!(!skipped_text.contains("VALUE=set later"), "{skipped_text}");
}

#[test]
fn fake_controls_leave_default_invalid_and_no_record_launches_inert() {
    let Some(python) = traced_python() else {
        return;
    };
    let emitter = reference_emitter();
    let argv = [
        python.to_str().unwrap(),
        "driver.py",
        emitter.to_str().unwrap(),
    ];

    let default = ShimFixture::new("default-inert");
    default.write("driver.py", DYNAMIC_DRIVER);
    assert!(default
        .events(&argv, &[("STOOP_SHIMS", "default")])
        .is_empty());
    let result = default.run(&argv, &[("STOOP_SHIMS", "default")]);
    let text = success(&result);
    assert!(
        text.contains("VALUE=<unset>") && text.contains("stoop: recorded"),
        "{text}"
    );
    assert!(!text.contains("runtime hooks:"), "{text}");

    let invalid = ShimFixture::new("invalid-selector");
    invalid.write("driver.py", DYNAMIC_DRIVER);
    let result = invalid.run(&argv, &[("STOOP_SHIMS", "not-a-runtime")]);
    let text = success(&result);
    assert!(text.contains("VALUE=<unset>"), "{text}");
    assert_eq!(
        text.matches("invalid STOOP_SHIMS value").count(),
        1,
        "{text}"
    );
    assert!(!text.contains("runtime hooks:"), "{text}");

    let unrecorded = ShimFixture::new("no-record-inert");
    unrecorded.write(
        "driver.py",
        "import os\nprint('EVENTS=' + str('STOOP_SHIM_EVENTS' in os.environ))\n",
    );
    let argv = [python.to_str().unwrap(), "driver.py"];
    let result = unrecorded.run_with_options(&["--no-record"], &argv, &[]);
    let text = success(&result);
    assert!(text.contains("EVENTS=False"), "{text}");
    assert!(!text.contains("stoop: recorded"), "{text}");
    assert!(
        !unrecorded.store.join("proofs/shim.json").exists(),
        "{text}"
    );
}

#[test]
fn fake_bad_protocol_vectors_refuse_recording() {
    let Some(python) = traced_python() else {
        return;
    };
    let python = python.to_str().unwrap();
    let emitter = reference_emitter();
    let emitter = emitter.to_str().unwrap();
    let cases = [
        (
            "sequence",
            include_str!("../shims/protocol/bad-sequence.ndjson"),
            "sequence has a gap",
        ),
        (
            "truncated",
            include_str!("../shims/protocol/bad-truncated.ndjson"),
            "without a newline",
        ),
        (
            "lost",
            include_str!("../shims/protocol/bad-lost.ndjson"),
            "lost: too many names",
        ),
        (
            "operation",
            include_str!("../shims/protocol/bad-operation.ndjson"),
            "unknown file operation",
        ),
        (
            "async",
            include_str!("../shims/protocol/bad-async.ndjson"),
            "no bye",
        ),
    ];
    for (name, vector, reason) in cases {
        let fixture = ShimFixture::new(name);
        fixture.write("vector.ndjson", vector);
        fixture.write("driver.py", r#"import os, pathlib, subprocess, sys
subprocess.run((['/bin/sh'] if os.name != 'nt' else [sys.executable]) + [sys.argv[1], 'env', 'get', 'GITHUB_' + 'GOOD_CONTROL'], check=True)
token = os.environ['STOOP_SHIM_RUN']
data = pathlib.Path('vector.ndjson').read_bytes().replace(b'"run":"fixture"', ('"run":"' + token + '"').encode())
path = pathlib.Path(os.environ['STOOP_SHIM_EVENTS']) / '1-0123456789abcdef.ndjson'
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, 'wb') as stream:
    stream.write(data)
print('VECTOR=' + sys.argv[2])
"#);
        let argv = [python, "driver.py", emitter, name];
        let result = fixture.run(&argv, &[]);
        let text = success(&result);
        assert!(text.contains(&format!("VECTOR={name}")), "{text}");
        assert!(
            text.contains("not recorded")
                && text.contains("runtime hook evidence:")
                && text.contains(reason),
            "{name}: {text}"
        );
        assert!(
            !fixture.store.join("proofs/shim.json").exists(),
            "{name}: {text}"
        );
    }
}

#[test]
fn fake_reads_inside_the_launch_run_folder_are_ignored() {
    let Some(python) = traced_python() else {
        return;
    };
    let fixture = ShimFixture::new("ignored-run-folder");
    fixture.write(
        "driver.py",
        r#"import os, pathlib, subprocess, sys
folder = pathlib.Path(os.environ['STOOP_SHIM_EVENTS']).parent
p = folder / 'fixture-marker'
p.write_text('run-folder-data')
print('READ=' + p.read_text())
subprocess.run((['/bin/sh'] if os.name != 'nt' else [sys.executable]) + [sys.argv[1], 'file', 'open', str(p), 'true'], check=True)
"#,
    );
    let emitter = reference_emitter();
    let argv = [
        python.to_str().unwrap(),
        "driver.py",
        emitter.to_str().unwrap(),
    ];
    let destination = fixture.root.join("uncreated-github-output");
    let env = [("GITHUB_OUTPUT", destination.to_str().unwrap())];
    let result = fixture.run(&argv, &env);
    let text = success(&result);
    assert!(
        text.contains("READ=run-folder-data") && text.contains("stoop: recorded"),
        "{text}"
    );
    let proof: serde_json::Value = serde_json::from_slice(
        &std::fs::read(fixture.store.join("proofs/shim.json")).expect("recorded proof"),
    )
    .unwrap();
    let inputs = &proof["proofs"][0]["inputs"];
    assert!(
        !inputs.to_string().contains("fixture-marker"),
        "run-folder file leaked into inputs: {inputs}"
    );
    let explanation = fixture.explain(&argv, &env);
    assert!(explanation.contains("stoop: skip shim:"), "{explanation}");
}

#[test]
fn fake_install_tampering_refuses_recording() {
    let Some(python) = traced_python() else {
        return;
    };
    let fixture = ShimFixture::new("install-tamper");
    fixture.write(
        "driver.py",
        r#"import os, pathlib, subprocess, sys
subprocess.run((['/bin/sh'] if os.name != 'nt' else [sys.executable]) + [sys.argv[1], 'env', 'get', 'GITHUB_' + 'GOOD_CONTROL'], check=True)
home = pathlib.Path(os.environ['STOOP_SHIM_HOME'])
install = next(p for p in home.iterdir() if p.name.startswith('v1-') and p.is_dir())
os.chmod(install, 0o700)
(install / 'unexpected').write_text('changed')
print('INSTALL=changed')
"#,
    );
    let emitter = reference_emitter();
    let argv = [
        python.to_str().unwrap(),
        "driver.py",
        emitter.to_str().unwrap(),
    ];
    let result = fixture.run(&argv, &[]);
    let text = success(&result);
    assert!(text.contains("INSTALL=changed"), "{text}");
    assert!(
        text.contains("not recorded")
            && text.contains("runtime hook evidence: a command changed stoop's runtime hooks"),
        "{text}"
    );
    assert!(!fixture.store.join("proofs/shim.json").exists(), "{text}");
}

#[cfg(feature = "fault-injection")]
#[test]
fn fake_tracer_missed_read_refuses_but_disabled_hooks_do_not() {
    let Some(python) = traced_python() else {
        return;
    };
    let emitter = reference_emitter();
    let emitter = emitter.to_str().unwrap();
    for (name, shims, refuse) in [
        ("trace-drop", "fake", true),
        ("trace-drop-disabled", "0", false),
    ] {
        let fixture = ShimFixture::new(name);
        fixture.write("input.txt", "the input");
        fixture.write(
            "driver.py",
            r#"import os, pathlib, subprocess, sys
p = pathlib.Path('input.txt').resolve()
print('READ=' + p.read_text())
subprocess.run((['/bin/sh'] if os.name != 'nt' else [sys.executable]) + [sys.argv[1], 'file', 'open', str(p), 'true'], check=True)
"#,
        );
        let input = fixture.root.join("input.txt");
        let argv = [python.to_str().unwrap(), "driver.py", emitter];
        let result = fixture.run(
            &argv,
            &[
                ("STOOP_SHIMS", shims),
                ("STOOP_TEST_TRACE_DROP", input.to_str().unwrap()),
            ],
        );
        let text = success(&result);
        assert!(text.contains("READ=the input"), "{text}");
        if refuse {
            assert!(
                text.contains("not recorded")
                    && text.contains("the fake hook saw open")
                    && text.contains("which the tracer did not see"),
                "{text}"
            );
            assert!(!fixture.store.join("proofs/shim.json").exists(), "{text}");
        } else {
            assert!(text.contains("stoop: recorded"), "{text}");
        }
    }
}

#[test]
fn fake_ignore_env_overrides_observed_and_force_overrides_ignore() {
    let Some(python) = traced_python() else {
        return;
    };
    let emitter = reference_emitter();
    let emitter = emitter.to_str().unwrap();
    let argv = [python.to_str().unwrap(), "driver.py", emitter];
    for (name, options, should_skip) in [
        (
            "ignore-env",
            vec!["--ignore-env", "GITHUB_STOOP_PROBE"],
            true,
        ),
        (
            "force-env",
            vec![
                "--ignore-env",
                "GITHUB_STOOP_PROBE",
                "--env",
                "GITHUB_STOOP_PROBE",
            ],
            false,
        ),
    ] {
        let fixture = ShimFixture::new(name);
        fixture.write("driver.py", DYNAMIC_DRIVER);
        let first = fixture.run_with_options(&options, &argv, &[]);
        let text = success(&first);
        assert!(
            text.contains("VALUE=<unset>") && text.contains("stoop: recorded"),
            "{text}"
        );
        let second =
            fixture.run_with_options(&options, &argv, &[("GITHUB_STOOP_PROBE", "set later")]);
        let text = success(&second);
        if should_skip {
            assert!(
                text.contains("stoop: skip") && !text.contains("VALUE=set later"),
                "{text}"
            );
        } else {
            assert!(
                !text.contains("stoop: skip")
                    && text.contains("VALUE=set later")
                    && text.contains("GITHUB_STOOP_PROBE"),
                "{text}"
            );
        }
    }
}

#[test]
fn explicitly_mentioned_stoop_shim_controls_count() {
    let Some(python) = traced_python() else {
        return;
    };
    let fixture = ShimFixture::new("explicit-shim-control");
    fixture.write(
        "driver.py",
        "import os\nprint('CONTROL=' + os.environ['STOOP_SHIM_DIAGNOSTIC'])\n",
    );
    let argv = [python.to_str().unwrap(), "driver.py"];
    let first = fixture.run(&argv, &[("STOOP_SHIM_DIAGNOSTIC", "0")]);
    let text = success(&first);
    assert!(
        text.contains("CONTROL=0") && text.contains("stoop: recorded"),
        "{text}"
    );
    let second = fixture.run(&argv, &[("STOOP_SHIM_DIAGNOSTIC", "1")]);
    let text = success(&second);
    assert!(
        text.contains("CONTROL=1")
            && text.contains("STOOP_SHIM_DIAGNOSTIC")
            && !text.contains("stoop: skip"),
        "{text}"
    );
}

#[cfg(windows)]
#[test]
fn fake_windows_diagnostic_reports_names_and_never_records() {
    let Some(python) = python() else { return };
    let fixture = ShimFixture::new("windows-diagnostic");
    fixture.write("driver.py", DYNAMIC_DRIVER);
    let emitter = reference_emitter();
    let argv = [
        python.to_str().unwrap(),
        "driver.py",
        emitter.to_str().unwrap(),
    ];
    for _ in 0..2 {
        let result = fixture.run(&argv, &[("STOOP_SHIM_DIAGNOSTIC", "1")]);
        let text = success(&result);
        assert!(
            text.contains("VALUE=<unset>")
                && text.contains("fake")
                && text.contains("GITHUB_STOOP_PROBE"),
            "{text}"
        );
        assert!(
            !text.contains("stoop: recorded") && !text.contains("stoop: skip"),
            "{text}"
        );
        assert!(!fixture.store.join("proofs/shim.json").exists(), "{text}");
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn fake_unit_only_unset_name_refuses_the_unit_proof() {
    let suite = units_common::Suite::new();
    suite.executable(
        "t",
        r#"#!/bin/sh
set -eu
if [ "$#" -eq 0 ]; then set -- tests/a.t tests/b.t tests/c.t; fi
for file in "$@"; do
  content=$(cat "$file")
  case "$content" in
    *UNIT_PROBE*)
      name="GITHUB_"
      name="${name}STOOP_UNIT_PROBE"
      /bin/sh "$EMIT" env get "$name"
      value=$(printenv "$name" || :)
      if [ "$value" = fail ]; then exit 1; fi
      ;;
  esac
done
"#,
    );
    let emitter = reference_emitter();
    let shim_home = ShimFixture::new("unit-home");
    let home = &shim_home.home;
    let env = [
        ("STOOP_SHIMS", "fake"),
        ("STOOP_SHIM_HOME", home.to_str().unwrap()),
        ("STOOP_SPLIT", "1"),
        ("EMIT", emitter.to_str().unwrap()),
    ];
    let first = suite.hook(&env);
    assert!(first.status.success(), "{}", output_text(&first));
    suite.write("tests/b.t", "UNIT_PROBE\n");
    let changed = suite.hook(&env);
    let text = output_text(&changed);
    assert_eq!(changed.status.code(), Some(125), "{text}");
    assert!(
        text.contains("not recorded for")
            && text.contains("runtime hook evidence:")
            && text.contains("GITHUB_STOOP_UNIT_PROBE"),
        "{text}"
    );
    let mut fail_env = env.to_vec();
    fail_env.push(("GITHUB_STOOP_UNIT_PROBE", "fail"));
    let rerun = suite.hook(&fail_env);
    let text = output_text(&rerun);
    assert_eq!(rerun.status.code(), Some(1), "{text}");
    assert!(!text.contains("stoop: skip"), "{text}");
}

#[test]
fn fake_prune_command_removes_an_unused_install() {
    let Some(python) = traced_python() else {
        return;
    };
    let fixture = ShimFixture::new("prune");
    fixture.write("driver.py", DYNAMIC_DRIVER);
    let emitter = reference_emitter();
    let argv = [
        python.to_str().unwrap(),
        "driver.py",
        emitter.to_str().unwrap(),
    ];
    let recorded = fixture.run(&argv, &[]);
    assert!(recorded.status.success(), "{}", output_text(&recorded));
    let mut command = support::stoop();
    common::clear_env(&mut command);
    let output = command
        .arg("prune")
        .arg("--shims")
        .env("STOOP_SHIM_HOME", &fixture.home)
        .output()
        .unwrap();
    let text = output_text(&output);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("pruned 1 runtime hook installs"), "{text}");
}

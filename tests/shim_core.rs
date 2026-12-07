//! End-to-end coverage of the debug-only fake runtime and the tracer boundary.
#![cfg(debug_assertions)]

mod common;
mod support;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod units_common;

use common::shim::ShimFixture;
#[cfg(unix)]
use common::shim::{require, tracer};
use std::path::PathBuf;
use std::process::Output;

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

#[cfg(unix)]
fn shell() -> Option<PathBuf> {
    if !tracer() {
        assert!(
            std::env::var_os("STOOP_REQUIRE_SHIM_FAKE").is_none(),
            "STOOP_REQUIRE_SHIM_FAKE requires a recording tracer"
        );
        return None;
    }
    require("fake", "/bin/sh")
}

#[cfg(unix)]
fn emitter() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("shims/protocol/emit.sh")
}

#[cfg(unix)]
const DYNAMIC_DRIVER: &str = r#"#!/bin/sh
name=GITHUB_
name=${name}STOOP_PROBE
/bin/sh "$1" env get "$name"
value=$(printenv "$name"; :)
if [ -n "$value" ]; then printf 'VALUE=%s\n' "$value"; else printf 'VALUE=<unset>\n'; fi
"#;

#[cfg(unix)]
#[test]
fn enabling_runtime_hooks_requires_a_hooked_proof() {
    let Some(shell) = shell() else { return };
    let argv = [shell.to_str().unwrap(), "driver.sh"];
    for (name, options) in [
        ("runtime-enable", &[][..]),
        (
            "runtime-enable-ignored",
            &["--ignore-env", "STOOP_SHIMS"][..],
        ),
    ] {
        let fixture = ShimFixture::new(name);
        fixture.write("driver.sh", "printf 'EXECUTED\\n'\n");
        let disabled = [("STOOP_SHIMS", "0")];
        let first = success(&fixture.run_with_options(options, &argv, &disabled));
        assert!(
            first.contains("stoop: recorded") && first.contains("EXECUTED"),
            "{first}"
        );

        let explanation = fixture.explain_with_options(options, &argv, &[]);
        assert!(
            explanation.contains("stoop: would run shim:")
                && explanation.contains("runtime hook fake"),
            "{explanation}"
        );
        let enabled = success(&fixture.run_with_options(options, &argv, &[]));
        assert!(
            enabled.contains("stoop: recorded") && enabled.contains("EXECUTED"),
            "{enabled}"
        );
        let repeated = success(&fixture.run_with_options(options, &argv, &[]));
        assert!(
            repeated.contains("stoop: skip") && !repeated.contains("EXECUTED"),
            "{repeated}"
        );
        let disabled_again = success(&fixture.run_with_options(options, &argv, &disabled));
        assert!(
            disabled_again.contains("stoop: skip") && !disabled_again.contains("EXECUTED"),
            "{disabled_again}"
        );
    }
}

#[cfg(unix)]
#[test]
fn enabling_a_hook_preserves_changed_input_witnesses() {
    let Some(shell) = shell() else { return };
    let fixture = ShimFixture::new("runtime-enable-stale-input");
    fixture.write(
        "driver.sh",
        "cat watched >/dev/null\nprintf 'EXECUTED\\n'\n",
    );
    fixture.write("watched", "before");
    let watched = fixture.root.join("watched");
    let modified = std::fs::metadata(&watched).unwrap().modified().unwrap();
    let argv = [shell.to_str().unwrap(), "driver.sh"];
    let initial = success(&fixture.run(&argv, &[("STOOP_SHIMS", "0")]));
    assert!(initial.contains("stoop: recorded"), "{initial}");

    fixture.write("watched", "after!");
    std::fs::OpenOptions::new()
        .write(true)
        .open(&watched)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(modified))
        .unwrap();
    let result = success(&fixture.run(&argv, &[]));
    assert!(result.contains("EXECUTED"), "{result}");
    if cfg!(target_os = "linux") {
        assert!(
            result.contains("stoop: recorded") && !result.contains("not recorded"),
            "{result}"
        );
    } else {
        // DTrace cannot establish a whole-file consumption witness.
        assert!(
            result.contains("not recorded")
                && result.contains("kept its size and modification time"),
            "{result}"
        );
    }
}

#[cfg(unix)]
#[test]
fn explain_matches_a_run_when_the_shim_home_is_unusable() {
    let Some(shell) = shell() else { return };
    let fixture = ShimFixture::new("unusable-shim-home");
    std::fs::remove_dir(&fixture.home).unwrap();
    std::fs::write(&fixture.home, b"not a directory").unwrap();
    fixture.write("driver.sh", "printf 'EXECUTED\\n'\n");
    let argv = [shell.to_str().unwrap(), "driver.sh"];
    let first = success(&fixture.run(&argv, &[("STOOP_SHIMS", "0")]));
    assert!(first.contains("stoop: recorded"), "{first}");
    let explanation = fixture.explain(&argv, &[]);
    assert!(explanation.contains("stoop: skip shim:"), "{explanation}");
    let result = success(&fixture.run(&argv, &[]));
    assert!(result.contains("stoop: skip shim:"), "{result}");
}

#[cfg(unix)]
#[test]
fn fake_dynamic_environment_adds_an_unset_name_without_replacing_the_tracer() {
    let Some(shell) = shell() else { return };
    let emitter = emitter();
    let argv = [
        shell.to_str().unwrap(),
        "driver.sh",
        emitter.to_str().unwrap(),
    ];
    let fixture = ShimFixture::new("dynamic-env");
    fixture.write("driver.sh", DYNAMIC_DRIVER);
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
    let first = success(&fixture.run(&argv, &[]));
    assert!(
        first.contains("VALUE=<unset>")
            && first.contains("stoop: recorded")
            && first.contains("runtime hooks: fake"),
        "{first}"
    );
    let explanation = fixture.explain(&argv, &[("GITHUB_STOOP_PROBE", "set later")]);
    assert!(
        explanation.contains("stoop: would run shim:")
            && explanation.contains("GITHUB_STOOP_PROBE")
            && explanation.contains("read through the fake hook")
            && explanation.contains("runtime hooks: fake"),
        "{explanation}"
    );
    assert!(!explanation.contains("set later"), "{explanation}");
    let rerun = success(&fixture.run(&argv, &[("GITHUB_STOOP_PROBE", "set later")]));
    assert!(
        rerun.contains("VALUE=set later") && !rerun.contains("stoop: skip"),
        "{rerun}"
    );

    let disabled = ShimFixture::new("dynamic-env-disabled");
    disabled.write("driver.sh", DYNAMIC_DRIVER);
    let first = success(&disabled.run(&argv, &[("STOOP_SHIMS", "0")]));
    assert!(
        first.contains("VALUE=<unset>") && first.contains("stoop: recorded"),
        "{first}"
    );
    let explanation = disabled.explain(
        &argv,
        &[("STOOP_SHIMS", "0"), ("GITHUB_STOOP_PROBE", "set later")],
    );
    assert!(explanation.contains("stoop: skip shim:"), "{explanation}");
    let skipped = success(&disabled.run(
        &argv,
        &[("STOOP_SHIMS", "0"), ("GITHUB_STOOP_PROBE", "set later")],
    ));
    assert!(
        skipped.contains("stoop: skip") && !skipped.contains("VALUE=set later"),
        "{skipped}"
    );
}

#[cfg(unix)]
#[test]
fn fake_controls_leave_default_invalid_and_no_record_launches_inert() {
    let Some(shell) = shell() else { return };
    let emitter = emitter();
    let argv = [
        shell.to_str().unwrap(),
        "driver.sh",
        emitter.to_str().unwrap(),
    ];
    let default = ShimFixture::new("default-inert");
    default.write("driver.sh", DYNAMIC_DRIVER);
    assert!(default
        .events(&argv, &[("STOOP_SHIMS", "default")])
        .is_empty());
    let result = success(&default.run(&argv, &[("STOOP_SHIMS", "default")]));
    assert!(
        result.contains("VALUE=<unset>")
            && result.contains("stoop: recorded")
            && !result.contains("runtime hooks:"),
        "{result}"
    );
    let invalid = ShimFixture::new("invalid-selector");
    invalid.write("driver.sh", DYNAMIC_DRIVER);
    let result = success(&invalid.run(&argv, &[("STOOP_SHIMS", "not-a-runtime")]));
    assert!(
        result.contains("VALUE=<unset>") && !result.contains("runtime hooks:"),
        "{result}"
    );
    assert_eq!(
        result.matches("invalid STOOP_SHIMS value").count(),
        1,
        "{result}"
    );
    let unrecorded = ShimFixture::new("no-record-inert");
    unrecorded.write("driver.sh", "if [ \"${STOOP_SHIM_EVENTS+x}\" = x ]; then echo EVENTS=True; else echo EVENTS=False; fi\n");
    let argv = [shell.to_str().unwrap(), "driver.sh"];
    let result = success(&unrecorded.run_with_options(&["--no-record"], &argv, &[]));
    assert!(
        result.contains("EVENTS=False") && !result.contains("stoop: recorded"),
        "{result}"
    );
    assert!(
        !unrecorded.store.join("proofs/shim.json").exists(),
        "{result}"
    );
}

#[cfg(unix)]
#[test]
fn fake_bad_protocol_vectors_refuse_recording() {
    let Some(shell) = shell() else { return };
    let emitter = emitter();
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
        fixture.write("driver.sh", r#"#!/bin/sh
/bin/sh "$1" env get GITHUB_GOOD_CONTROL
sync=true
[ "$2" = async ] && sync=false
file=$STOOP_SHIM_EVENTS/1-0123456789abcdef.ndjson
hello='{"t":"hello","v":1,"run":"'"$STOOP_SHIM_RUN"'","rt":"fake","rtv":"1","pid":1,"ppid":0,"inst":"0123456789abcdef","sync":'"$sync"',"seq":0}'
if [ "$2" = truncated ]; then
  printf '%s' "$hello" > "$file"
else
  printf '%s\n' "$hello" > "$file"
  tail -n +2 vector.ndjson >> "$file"
fi
printf 'VECTOR=%s\n' "$2"
"#);
        let argv = [
            shell.to_str().unwrap(),
            "driver.sh",
            emitter.to_str().unwrap(),
            name,
        ];
        let text = success(&fixture.run(&argv, &[]));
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

#[cfg(target_os = "linux")]
const RECEIVE_DESCRIPTOR: &str = r#"import array, os, socket
sender, receiver = socket.socketpair()
source = os.open("/dev/null", os.O_RDONLY)
sender.sendmsg([b"x"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [source]))])
payload, ancillary, flags, address = receiver.recvmsg(1, socket.CMSG_SPACE(array.array("i").itemsize))
assert payload == b"x"
fds = array.array("i")
fds.frombytes(ancillary[0][2][:fds.itemsize])
os.close(fds[0])
os.close(source)
sender.close()
receiver.close()
print("RECEIVED_DESCRIPTOR")
"#;

#[cfg(target_os = "linux")]
#[test]
fn received_descriptor_keeps_leased_runtime_hooks() {
    let Some(python) = require("fake", "python3") else {
        return;
    };
    let fixture = ShimFixture::new("received-descriptor");
    if !fixture.ext4_home_or_skip() {
        return;
    }
    fixture.write("driver.py", RECEIVE_DESCRIPTOR);
    let argv = [python.to_str().unwrap(), "driver.py"];
    let text = success(&fixture.run(&argv, &[]));
    assert!(
        text.contains("RECEIVED_DESCRIPTOR") && text.contains("stoop: recorded"),
        "{text}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn received_descriptor_with_tmpfs_hook_home_names_tmpfs() {
    let Some(python) = require("fake", "python3") else {
        return;
    };
    let Some(fixture) = ShimFixture::with_home_on_tmpfs("tmpfs-received") else {
        return;
    };
    fixture.write("driver.py", RECEIVE_DESCRIPTOR);
    let argv = [python.to_str().unwrap(), "driver.py"];
    let text = success(&fixture.run(&argv, &[]));
    assert!(
        text.contains("RECEIVED_DESCRIPTOR")
            && text.contains("not recorded")
            && text.contains(
                "runtime hook files were on tmpfs, and stoop trusts read leases only on ext4"
            ),
        "{text}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn tmpfs_hook_home_without_descriptor_reception_still_records() {
    let Some(shell) = shell() else { return };
    let Some(fixture) = ShimFixture::with_home_on_tmpfs("tmpfs-plain") else {
        return;
    };
    fixture.write("driver.sh", "printf 'PLAIN\\n'\n");
    let argv = [shell.to_str().unwrap(), "driver.sh"];
    let text = success(&fixture.run(&argv, &[]));
    assert!(
        text.contains("PLAIN") && text.contains("stoop: recorded"),
        "{text}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn in_flight_writable_hook_descriptor_refuses_recording() {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    let Some(python) = require("fake", "python3") else {
        return;
    };
    let fixture = ShimFixture::new("in-flight-hook-fd");
    if !fixture.ext4_home_or_skip() {
        return;
    }
    fixture.write("warm.py", "print('warm')\n");
    assert!(
        success(&fixture.run(&[python.to_str().unwrap(), "warm.py"], &[]))
            .contains("stoop: recorded")
    );
    let install = std::fs::read_dir(&fixture.home)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("v1-")
        })
        .unwrap();
    let hook = install.join("fake/emit.sh");
    let (sender, receiver) = UnixStream::pair().unwrap();
    let sender_fd = sender.as_raw_fd();
    let receiver_fd = receiver.as_raw_fd();
    let helper = r#"import array, os, socket, sys
path, sock = sys.argv[1], socket.socket(fileno=int(sys.argv[2]))
mode = os.stat(path).st_mode & 0o777
os.chmod(path, mode | 0o200)
fd = os.open(path, os.O_RDWR)
os.chmod(path, mode)
sock.sendmsg([b"x"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))])
os.close(fd)
sock.close()
"#;
    let mut command = Command::new(&python);
    command
        .args(["-c", helper])
        .arg(&hook)
        .arg(sender_fd.to_string());
    // SAFETY: the sender stays open until the helper has been spawned.
    unsafe {
        command.pre_exec(move || {
            let flags = libc::fcntl(sender_fd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(sender_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let helper = command.output().unwrap();
    assert!(helper.status.success(), "{}", output_text(&helper));
    drop(sender);
    fixture.write(
        "driver.py",
        r#"import array, os, socket, sys
sock = socket.socket(fileno=int(sys.argv[1]))
payload, ancillary, flags, address = sock.recvmsg(1, socket.CMSG_SPACE(array.array("i").itemsize))
assert payload == b"x"
fds = array.array("i")
fds.frombytes(ancillary[0][2][:fds.itemsize])
fd = fds[0]
original = os.pread(fd, 8, 0)
assert len(original) == 8
os.pwrite(fd, b"tampered", 0)
os.pwrite(fd, original, 0)
os.close(fd)
sock.close()
print("RESTORED_HOOK_BYTES")
"#,
    );
    let fd = receiver_fd.to_string();
    let argv = [python.to_str().unwrap(), "driver.py", fd.as_str()];
    let text = success(&fixture.run_with_fd(&argv, &[], receiver_fd));
    assert!(
        text.contains("RESTORED_HOOK_BYTES")
            && text.contains("not recorded")
            && text.contains("could not lease"),
        "{text}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn nested_seccomp_filters_refuse_hook_recording() {
    let Some(python) = require("fake", "python3") else {
        return;
    };
    for (mode, hooks, expected, listener) in [
        ("listener", "fake", "MKDIRAT=0 ERRNO=0 EXISTS=1", true),
        (
            "listener-highbits",
            "fake",
            "MKDIRAT=0 ERRNO=0 EXISTS=1",
            true,
        ),
        ("probe", "fake", "PROBE=-1 ERRNO=14", false),
        ("prctl", "fake", "MKDIRAT=-1 ERRNO=38 EXISTS=0", false),
        ("errno", "fake", "MKDIRAT=-1 ERRNO=1 EXISTS=0", false),
        ("listener", "off", "MKDIRAT=0 ERRNO=0 EXISTS=1", false),
    ] {
        let fixture = ShimFixture::new(mode);
        fixture.write(
            "driver.py",
            include_str!("fixtures/shim/seccomp_listener.py"),
        );
        let argv = [python.to_str().unwrap(), "driver.py", mode];
        let text = success(&fixture.run(&argv, &[("STOOP_SHIMS", hooks)]));
        assert!(text.contains(expected), "{mode}: {text}");
        let refusal = text.contains("installed a seccomp notification listener");
        assert_eq!(refusal, listener, "{mode}: {text}");
        if listener {
            assert!(text.contains("not recorded"), "{mode}: {text}");
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn linux_complete_prefix_truncation_refuses_recording() {
    let Some(shell) = shell() else { return };
    let fixture = ShimFixture::new("complete-prefix-truncation");
    fixture.write(
        "driver.sh",
        r#"#!/bin/sh
file=$STOOP_SHIM_EVENTS/1-0123456789abcdef.ndjson
hello='{"t":"hello","v":1,"run":"'"$STOOP_SHIM_RUN"'","rt":"fake","rtv":"1","pid":1,"ppid":0,"inst":"0123456789abcdef","sync":true,"seq":0}'
printf '%s\n' "$hello" > "$file"
printf '%s\n' '{"t":"env","op":"get","name":"GITHUB_STOOP_PROBE","seq":1}' >> "$file"
size=$(printf '%s\n' "$hello" | wc -c)
truncate -s "$size" "$file"
echo truncated
"#,
    );
    let argv = [shell.to_str().unwrap(), "driver.sh"];
    let text = success(&fixture.run(&argv, &[]));
    assert!(
        text.contains("truncated")
            && text.contains("not recorded")
            && text.contains("runtime hook evidence: a command destructively changed"),
        "{text}"
    );
    assert!(!fixture.store.join("proofs/shim.json").exists(), "{text}");
}

#[cfg(target_os = "linux")]
#[test]
fn linux_traced_empty_and_synchronous_streams_without_bye_record() {
    let Some(shell) = shell() else { return };
    let fixture = ShimFixture::new("traced-empty-and-sync-streams");
    fixture.write(
        "driver.sh",
        r#"#!/bin/sh
set -eu
: > "$STOOP_SHIM_EVENTS/1-0123456789abcdef.ndjson"
printf '{"t":"hello","v":1,"run":"%s","rt":"fake","rtv":"1","pid":2,"ppid":0,"inst":"0123456789abcdef","sync":true,"seq":0}\n' "$STOOP_SHIM_RUN" > "$STOOP_SHIM_EVENTS/2-0123456789abcdef.ndjson"
echo streams-created
"#,
    );
    let argv = [shell.to_str().unwrap(), "driver.sh"];
    let text = success(&fixture.run(&argv, &[]));
    assert!(
        text.contains("streams-created") && text.contains("stoop: recorded"),
        "{text}"
    );
    let proof: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fixture.store.join("proofs/shim.json")).unwrap())
            .unwrap();
    assert_eq!(
        proof["proofs"][0]["env_relevance"]["runtime_hooks"]["fake"],
        1
    );
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn forced_fake_recordings_keep_their_identity_and_refuse_scratch_destruction() {
    let Some(shell) = shell() else { return };
    let fixture = ShimFixture::new("stable-scratch-proof");
    fixture.write(
        "driver.sh",
        r#"#!/bin/sh
set -eu
/bin/sh "$1" env get GITHUB_STOOP_PROBE
if [ "${BAD_SCRATCH:-0}" = 1 ]; then
  for file in "$STOOP_SHIM_EVENTS"/*.ndjson; do
    : > "$file"
  done
fi
echo completed
"#,
    );
    let emitter = emitter();
    let argv = [
        shell.to_str().unwrap(),
        "driver.sh",
        emitter.to_str().unwrap(),
    ];
    let destination = fixture.root.join("uncreated-github-output");
    let destination = destination.to_str().unwrap();
    let force = [("STOOP_FULL", "1"), ("GITHUB_OUTPUT", destination)];
    let proof_path = fixture.store.join("proofs/shim.json");
    let first_output = success(&fixture.run(&argv, &force));
    assert!(first_output.contains("stoop: recorded"), "{first_output}");
    let first: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&proof_path).unwrap()).unwrap();
    assert_eq!(
        first["proofs"][0]["env_relevance"]["runtime_hooks"]["fake"],
        1
    );
    let digest = units_common::model_proof_digest(&first["proofs"][0]);
    let second_output = success(&fixture.run(&argv, &force));
    assert!(second_output.contains("stoop: recorded"), "{second_output}");
    let second: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&proof_path).unwrap()).unwrap();
    assert_eq!(second["proofs"].as_array().unwrap().len(), 1, "{second}");
    assert_eq!(
        units_common::model_proof_digest(&second["proofs"][0]),
        digest
    );
    let explanation = fixture.explain(&argv, &[("GITHUB_OUTPUT", destination)]);
    assert!(explanation.contains("stoop: skip shim:"), "{explanation}");

    let destructive = [
        ("STOOP_FULL", "1"),
        ("GITHUB_OUTPUT", destination),
        ("BAD_SCRATCH", "1"),
    ];
    let refused = success(&fixture.run(&argv, &destructive));
    assert!(
        refused.contains("not recorded")
            && refused.contains("runtime hook evidence: a command destructively changed"),
        "{refused}"
    );
    let retained: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&proof_path).unwrap()).unwrap();
    assert_eq!(
        retained["proofs"].as_array().unwrap().len(),
        1,
        "{retained}"
    );
    assert_eq!(
        units_common::model_proof_digest(&retained["proofs"][0]),
        digest
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_scratch_destructive_operations_refuse_recording() {
    let Some(python) = require("fake", "python3") else {
        return;
    };
    let cases = [
        "unlink-file",
        "unlink-events",
        "unlink-run",
        "rename-file",
        "rename-events",
        "rename-run",
        "replace-file",
        "truncate-file",
        "truncate-events",
        "truncate-run",
        "ftruncate-file",
        "ftruncate-events",
        "ftruncate-run",
        "open-truncate-file",
        "open-truncate-events",
        "open-truncate-run",
        "link",
        "linkat-empty",
        "linkat-proc-fd",
    ];
    for case in cases {
        let fixture = ShimFixture::new(case);
        fixture.write("outside-source", "outside");
        fixture.write(
            "driver.py",
            r#"import ctypes, json, os, sys
events = os.environ["STOOP_SHIM_EVENTS"]
run = os.path.dirname(events)
event = os.path.join(events, "1-0123456789abcdef.ndjson")
hello = dict(t="hello", v=1, run=os.environ["STOOP_SHIM_RUN"], rt="fake",
             rtv="1", pid=1, ppid=0, inst="0123456789abcdef", sync=True, seq=0)
with open(event, "a") as stream:
    stream.write(json.dumps(hello) + "\n")
    stream.write(json.dumps(dict(t="env", op="get", name="GITHUB_STOOP_PROBE", seq=1)) + "\n")
case = sys.argv[1]
if case.startswith(("unlink-", "rename-", "truncate-", "ftruncate-", "open-truncate-")):
    target = {"file": event, "events": events, "run": run}[case.rsplit("-", 1)[1]]
    try:
        if case.startswith("unlink-"):
            os.unlink(target)
        elif case.startswith("rename-"):
            os.rename(target, target + ".moved")
        elif case.startswith("ftruncate-"):
            fd = os.open(target, os.O_RDONLY if os.path.isdir(target) else os.O_WRONLY)
            try:
                os.ftruncate(fd, 0)
            finally:
                os.close(fd)
        elif case.startswith("open-truncate-"):
            fd = os.open(target, os.O_WRONLY | os.O_TRUNC)
            os.close(fd)
        else:
            os.truncate(target, 0)
    except OSError:
        pass
elif case == "replace-file":
    replacement = os.path.join(run, "replacement")
    with open(replacement, "w") as stream:
        stream.write(json.dumps(hello) + "\n")
    os.replace(replacement, event)
else:
    source = os.path.abspath("outside-source")
    destination = os.path.join(run, "linked-source")
    fd = os.open(source, os.O_RDONLY)
    if case == "link":
        os.link(source, destination)
    elif case == "linkat-proc-fd":
        libc = ctypes.CDLL(None, use_errno=True)
        result = libc.linkat(-100, os.fsencode("/proc/self/fd/" + str(fd)),
                             -100, os.fsencode(destination), 0x400)
        if result != 0:
            raise OSError(ctypes.get_errno(), "linkat AT_SYMLINK_FOLLOW")
    else:
        libc = ctypes.CDLL(None, use_errno=True)
        result = libc.linkat(fd, b"", -100, os.fsencode(destination), 0x1000)
        if result != 0:
            raise OSError(ctypes.get_errno(), "linkat AT_EMPTY_PATH")
    os.unlink(source)
    os.close(fd)
    assert os.stat(destination).st_nlink == 1
print("EXERCISED=" + case)
"#,
        );
        let argv = [python.to_str().unwrap(), "driver.py", case];
        let text = success(&fixture.run(&argv, &[]));
        assert!(
            text.contains(&format!("EXERCISED={case}"))
                && text.contains("not recorded")
                && text.contains("runtime hook evidence: a command destructively changed"),
            "{case}: {text}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn linux_ftruncate_through_external_hard_link_refuses_recording() {
    let Some(shell) = shell() else { return };
    let fixture = ShimFixture::new("outside-hard-link-truncate");
    let alias = fixture.root.join("outside-alias");
    fixture.write(
        "driver.sh",
        r#"#!/bin/sh
file=$STOOP_SHIM_EVENTS/1-0123456789abcdef.ndjson
hello='{"t":"hello","v":1,"run":"'"$STOOP_SHIM_RUN"'","rt":"fake","rtv":"1","pid":1,"ppid":0,"inst":"0123456789abcdef","sync":true,"seq":0}'
printf '%s\n' "$hello" > "$file"
printf '%s\n' '{"t":"env","op":"get","name":"GITHUB_STOOP_PROBE","seq":1}' >> "$file"
while [ ! -f "$1" ]; do sleep 0.01; done
size=$(printf '%s\n' "$hello" | wc -c)
python3 -c 'import os, sys; fd = os.open(sys.argv[1], os.O_WRONLY); os.ftruncate(fd, int(sys.argv[2])); os.close(fd)' "$1" "$size"
rm "$1"
echo truncated-alias
"#,
    );
    let argv = [
        shell.to_str().unwrap(),
        "driver.sh",
        alias.to_str().unwrap(),
    ];
    let output = std::thread::scope(|scope| {
        let command = scope.spawn(|| fixture.run(&argv, &[]));
        let start = std::time::Instant::now();
        let stream = loop {
            let stream = std::fs::read_dir(fixture.home.join("runs"))
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .map(|entry| entry.path().join("l0/1-0123456789abcdef.ndjson"))
                .find(|path| path.is_file());
            if let Some(stream) = stream {
                break stream;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(10),
                "event stream did not appear"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        // This thread is outside the traced process tree.
        std::fs::hard_link(stream, &alias).unwrap();
        command.join().unwrap()
    });
    let text = success(&output);
    assert!(
        text.contains("truncated-alias")
            && text.contains("not recorded")
            && text.contains("runtime hook evidence: a command destructively changed"),
        "{text}"
    );
}

#[cfg(unix)]
#[test]
fn fake_reads_inside_the_launch_run_folder_are_ignored() {
    let Some(shell) = shell() else { return };
    let fixture = ShimFixture::new("ignored-run-folder");
    fixture.write(
        "driver.sh",
        r#"#!/bin/sh
folder=${STOOP_SHIM_EVENTS%/*}
file=$folder/fixture-marker
i=0
while [ ! -f "$file" ]; do
  i=$((i + 1))
  [ "$i" -lt 1000 ] || exit 1
  sleep 0.01
done
printf 'READ='
cat "$file"
printf '\n'
/bin/sh "$1" file open "$file" true
:
"#,
    );
    let emitter = emitter();
    let argv = [
        shell.to_str().unwrap(),
        "driver.sh",
        emitter.to_str().unwrap(),
    ];
    let destination = fixture.root.join("uncreated-github-output");
    let env = [("GITHUB_OUTPUT", destination.to_str().unwrap())];
    let output = std::thread::scope(|scope| {
        let command = scope.spawn(|| fixture.run(&argv, &env));
        let start = std::time::Instant::now();
        let run = loop {
            let found = std::fs::read_dir(fixture.home.join("runs"))
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .map(|entry| entry.path())
                .find(|run| run.join("l0").is_dir());
            if let Some(run) = found {
                break run;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(10),
                "launch never appeared"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        // The harness plants this after launch, outside the traced process tree.
        std::fs::write(run.join("fixture-marker"), b"run-folder-data").unwrap();
        command.join().unwrap()
    });
    let text = success(&output);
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
    #[cfg(target_os = "linux")]
    assert!(explanation.contains("stoop: skip shim:"), "{explanation}");
    #[cfg(not(target_os = "linux"))]
    assert!(
        explanation.contains("stoop: would run shim:")
            && explanation.contains("proof environment relevance missing or changed")
            && !explanation.contains("stoop: skip shim:"),
        "{explanation}"
    );
}

#[cfg(unix)]
#[test]
fn ordinary_file_linked_from_run_folder_remains_an_input() {
    use std::os::unix::fs::symlink;
    let Some(shell) = shell() else { return };
    let fixture = ShimFixture::new("run-link-referent");
    let outside = fixture.home.parent().unwrap().join("external-input");
    std::fs::write(&outside, b"first").unwrap();
    fixture.write(
        "driver.sh",
        r#"#!/bin/sh
file=${STOOP_SHIM_EVENTS%/*}/input-link
i=0
while [ ! -L "$file" ]; do
  i=$((i + 1))
  [ "$i" -lt 1000 ] || exit 1
  sleep 0.01
done
cat "$file"
/bin/sh "$1" file open "$file" true
"#,
    );
    let emitter = emitter();
    let argv = [
        shell.to_str().unwrap(),
        "driver.sh",
        emitter.to_str().unwrap(),
    ];
    let output = std::thread::scope(|scope| {
        let command = scope.spawn(|| fixture.run(&argv, &[]));
        let start = std::time::Instant::now();
        let run = loop {
            if let Some(run) = std::fs::read_dir(fixture.home.join("runs"))
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .map(|entry| entry.path())
                .find(|run| run.join("l0").is_dir())
            {
                break run;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(10),
                "launch never appeared"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        // The harness plants this after launch, outside the traced process tree.
        symlink(&outside, run.join("input-link")).unwrap();
        command.join().unwrap()
    });
    let text = success(&output);
    assert!(text.contains("stoop: recorded"), "{text}");
    let proof: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fixture.store.join("proofs/shim.json")).unwrap())
            .unwrap();
    assert!(
        proof["proofs"][0]["inputs"]
            .to_string()
            .contains(outside.to_str().unwrap()),
        "external input {outside:?} missing from proof; TMPDIR={:?}, RUNNER_TEMP={:?}: {proof}",
        std::env::var_os("TMPDIR"),
        std::env::var_os("RUNNER_TEMP")
    );
    std::fs::write(&outside, b"changed").unwrap();
    let explanation = fixture.explain(&argv, &[]);
    assert!(
        explanation.contains("stoop: would run shim:"),
        "{explanation}"
    );
}

#[cfg(unix)]
#[test]
fn fake_install_tampering_refuses_recording() {
    let Some(shell) = shell() else { return };
    let fixture = ShimFixture::new("install-tamper");
    fixture.write(
        "driver.sh",
        r#"#!/bin/sh
/bin/sh "$1" env get GITHUB_GOOD_CONTROL
for install in "$STOOP_SHIM_HOME"/v1-*; do
  [ -d "$install" ] || continue
  chmod u+w "$install"
  printf changed > "$install/unexpected"
  break
done
printf 'INSTALL=changed\n'
"#,
    );
    let emitter = emitter();
    let argv = [
        shell.to_str().unwrap(),
        "driver.sh",
        emitter.to_str().unwrap(),
    ];
    let text = success(&fixture.run(&argv, &[]));
    assert!(
        text.contains("INSTALL=changed")
            && text.contains("not recorded")
            && text.contains("runtime hook evidence: a command changed stoop's runtime hooks"),
        "{text}"
    );
    assert!(!fixture.store.join("proofs/shim.json").exists(), "{text}");
}

#[cfg(all(unix, feature = "fault-injection"))]
#[test]
fn fake_tracer_missed_read_refuses_but_disabled_hooks_do_not() {
    let Some(shell) = shell() else { return };
    let emitter = emitter();
    for (name, shims, refuse) in [
        ("trace-drop", "fake", true),
        ("trace-drop-disabled", "0", false),
    ] {
        let fixture = ShimFixture::new(name);
        fixture.write("input.txt", "the input");
        fixture.write(
            "driver.sh",
            r#"#!/bin/sh
input=$PWD/input.txt
printf 'READ='
cat "$input"
printf '\n'
/bin/sh "$1" file open "$input" true
:
"#,
        );
        let input = fixture.root.join("input.txt");
        let argv = [
            shell.to_str().unwrap(),
            "driver.sh",
            emitter.to_str().unwrap(),
        ];
        let text = success(&fixture.run(
            &argv,
            &[
                ("STOOP_SHIMS", shims),
                ("STOOP_TEST_TRACE_DROP", input.to_str().unwrap()),
            ],
        ));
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

#[cfg(unix)]
#[test]
fn fake_ignore_env_overrides_observed_and_force_overrides_ignore() {
    let Some(shell) = shell() else { return };
    let emitter = emitter();
    let argv = [
        shell.to_str().unwrap(),
        "driver.sh",
        emitter.to_str().unwrap(),
    ];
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
        fixture.write("driver.sh", DYNAMIC_DRIVER);
        let first = success(&fixture.run_with_options(&options, &argv, &[]));
        assert!(
            first.contains("VALUE=<unset>") && first.contains("stoop: recorded"),
            "{first}"
        );
        let second = success(&fixture.run_with_options(
            &options,
            &argv,
            &[("GITHUB_STOOP_PROBE", "set later")],
        ));
        if should_skip {
            assert!(
                second.contains("stoop: skip") && !second.contains("VALUE=set later"),
                "{second}"
            );
        } else {
            assert!(
                !second.contains("stoop: skip")
                    && second.contains("VALUE=set later")
                    && second.contains("GITHUB_STOOP_PROBE"),
                "{second}"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn ignored_hook_name_must_be_bound_when_it_becomes_included() {
    let Some(shell) = shell() else { return };
    let emitter = emitter();
    let fixture = ShimFixture::new("ignored-then-included");
    fixture.write("driver.sh", DYNAMIC_DRIVER);
    let argv = [
        shell.to_str().unwrap(),
        "driver.sh",
        emitter.to_str().unwrap(),
    ];
    let first = success(&fixture.run_with_options(
        &["--ignore-env", "GITHUB_STOOP_PROBE"],
        &argv,
        &[("GITHUB_STOOP_PROBE", "initial")],
    ));
    assert!(first.contains("stoop: recorded"), "{first}");
    let included = success(&fixture.run(&argv, &[]));
    assert!(
        included.contains("VALUE=<unset>") && !included.contains("stoop: skip"),
        "{included}"
    );
    let unchanged = success(&fixture.run(&argv, &[]));
    assert!(unchanged.contains("stoop: skip"), "{unchanged}");
}

#[cfg(unix)]
#[test]
fn enumeration_respects_ignored_and_included_names() {
    let Some(shell) = shell() else { return };
    let emitter = emitter();
    let fixture = ShimFixture::new("enumeration-ignore");
    fixture.write(
        "driver.sh",
        "/bin/sh \"$1\" env enum\nprintf 'IGNORED=%s COUNTED=%s\\n' \"$GITHUB_STOOP_PROBE\" \"$GITHUB_STOOP_OTHER\"\n",
    );
    let argv = [
        shell.to_str().unwrap(),
        "driver.sh",
        emitter.to_str().unwrap(),
    ];
    let options = ["--ignore-env", "GITHUB_STOOP_PROBE"];
    let first = success(&fixture.run_with_options(
        &options,
        &argv,
        &[("GITHUB_STOOP_PROBE", "a"), ("GITHUB_STOOP_OTHER", "a")],
    ));
    assert!(first.contains("stoop: recorded"), "{first}");
    let ignored = success(&fixture.run_with_options(
        &options,
        &argv,
        &[("GITHUB_STOOP_PROBE", "b"), ("GITHUB_STOOP_OTHER", "a")],
    ));
    assert!(ignored.contains("stoop: skip"), "{ignored}");
    let counted = success(&fixture.run_with_options(
        &options,
        &argv,
        &[("GITHUB_STOOP_PROBE", "b"), ("GITHUB_STOOP_OTHER", "b")],
    ));
    assert!(
        !counted.contains("stoop: skip") && counted.contains("COUNTED=b"),
        "{counted}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn hook_enumeration_blocks_older_unhooked_proofs_and_binds_runner_names() {
    let Some(shell) = shell() else { return };
    let emitter = emitter();
    let fixture = ShimFixture::new("enumeration-floor");
    fixture.write(
        "driver.sh",
        "/usr/bin/env >/dev/null\n/bin/sh \"$1\" env enum\nprintf 'finished\\n'\n",
    );
    let argv = [
        shell.to_str().unwrap(),
        "driver.sh",
        emitter.to_str().unwrap(),
    ];
    let options = ["--ignore-env", "STOOP_FULL", "--ignore-env", "STOOP_SHIMS"];
    let cold = success(&fixture.run_with_options(
        &options,
        &argv,
        &[
            ("STOOP_SHIMS", "0"),
            ("STOOP_FULL", "1"),
            ("GITHUB_ENUM_PRESENT", "before"),
        ],
    ));
    assert!(cold.contains("stoop: recorded"), "{cold}");
    let path = fixture.store.join("proofs/shim.json");
    let older: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        older["proofs"][0]["env_relevance"]["hook_enumeration_floor"],
        false
    );
    assert_eq!(
        older["proofs"][0]["env_relevance"]["full_environment"],
        true
    );

    let hooked = success(&fixture.run_with_options(
        &options,
        &argv,
        &[("STOOP_FULL", "1"), ("GITHUB_ENUM_PRESENT", "before")],
    ));
    assert!(hooked.contains("stoop: recorded"), "{hooked}");
    let saved: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        saved["proofs"][0]["env_relevance"]["hook_enumeration_floor"],
        true
    );
    assert!(saved["proofs"][0]["env"]["GITHUB_ENUM_PRESENT"].is_string());
    for env in [
        vec![("GITHUB_ENUM_PRESENT", "after")],
        vec![
            ("GITHUB_ENUM_PRESENT", "before"),
            ("GITHUB_ENUM_ADDED", "new"),
        ],
    ] {
        let explanation = fixture.explain_with_options(&options, &argv, &env);
        assert!(
            explanation.contains("stoop: would run shim:"),
            "{explanation}"
        );
        assert!(!explanation.contains("stoop: skip shim:"), "{explanation}");
    }
}

#[cfg(unix)]
#[test]
fn explicitly_mentioned_stoop_shim_controls_count() {
    let Some(shell) = shell() else { return };
    let fixture = ShimFixture::new("explicit-shim-control");
    fixture.write(
        "driver.sh",
        "printf 'CONTROL=%s\\n' \"$STOOP_SHIM_DIAGNOSTIC\"\n",
    );
    let argv = [shell.to_str().unwrap(), "driver.sh"];
    let first = success(&fixture.run(&argv, &[("STOOP_SHIM_DIAGNOSTIC", "0")]));
    assert!(
        first.contains("CONTROL=0") && first.contains("stoop: recorded"),
        "{first}"
    );
    let second = success(&fixture.run(&argv, &[("STOOP_SHIM_DIAGNOSTIC", "1")]));
    assert!(
        second.contains("CONTROL=1")
            && second.contains("STOOP_SHIM_DIAGNOSTIC")
            && !second.contains("stoop: skip"),
        "{second}"
    );
}

#[cfg(windows)]
#[test]
fn fake_windows_emitter_helper() {
    use ring::rand::{SecureRandom, SystemRandom};
    use std::io::Write;
    if std::env::var_os("STOOP_SHIM_TEST_EMITTER").as_deref() != Some(std::ffi::OsStr::new("1")) {
        return;
    }
    let events = PathBuf::from(std::env::var_os("STOOP_SHIM_EVENTS").expect("events directory"));
    let run = std::env::var("STOOP_SHIM_RUN").expect("run token");
    let pid = std::process::id();
    let mut random = [0u8; 8];
    SystemRandom::new().fill(&mut random).unwrap();
    let instance = random
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let path = events.join(format!("{pid}-{instance}.ndjson"));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap();
    for event in [
        serde_json::json!({"t":"hello", "v":1, "run":run, "rt":"fake", "rtv":"1", "pid":pid, "ppid":0, "inst":instance, "sync":true, "seq":0}),
        serde_json::json!({"t":"env", "op":"get", "name":"GITHUB_STOOP_PROBE", "seq":1}),
        serde_json::json!({"t":"bye", "seq":2}),
    ] {
        let line = format!("{event}\n");
        file.write_all(line.as_bytes()).unwrap();
    }
    println!("VALUE=<unset>");
}

#[cfg(windows)]
#[test]
fn fake_windows_diagnostic_reports_names_and_never_records() {
    let fixture = ShimFixture::new("windows-diagnostic");
    let executable = std::env::current_exe().unwrap();
    let argv = [
        executable.to_str().unwrap(),
        "--exact",
        "fake_windows_emitter_helper",
        "--nocapture",
        "--test-threads=1",
    ];
    for _ in 0..2 {
        let output = fixture.run(
            &argv,
            &[
                ("STOOP_SHIM_DIAGNOSTIC", "1"),
                ("STOOP_SHIM_TEST_EMITTER", "1"),
            ],
        );
        let text = success(&output);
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
    let emitter = emitter();
    let shim_home = ShimFixture::new("unit-home");
    let env = [
        ("STOOP_SHIMS", "fake"),
        ("STOOP_SHIM_HOME", shim_home.home.to_str().unwrap()),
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

#[cfg(unix)]
#[test]
fn fake_prune_command_removes_an_unused_install() {
    let Some(shell) = shell() else { return };
    let fixture = ShimFixture::new("prune");
    fixture.write("driver.sh", DYNAMIC_DRIVER);
    let emitter = emitter();
    let argv = [
        shell.to_str().unwrap(),
        "driver.sh",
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
    assert!(
        output.status.success() && text.contains("pruned 1 runtime hook installs"),
        "{text}"
    );
}

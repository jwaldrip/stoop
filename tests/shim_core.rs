//! End-to-end coverage of the debug-only fake runtime and the tracer boundary.
#![cfg(debug_assertions)]

mod common;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[path = "common/proof_digest.rs"]
mod proof_digest;
mod support;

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
#[ignore = "removed in Z2"]
fn enabling_runtime_hooks_requires_a_hooked_proof() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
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
#[ignore = "removed in Z2"]
fn enabling_a_hook_preserves_changed_input_witnesses() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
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
    let disabled = [
        ("STOOP_SHIMS", "0"),
        ("GITHUB_TEST_NOISE", "fixture"),
        ("NSC_VM_ID", "fixture"),
    ];
    let initial = success(&fixture.run_isolated(&argv, &disabled));
    assert!(initial.contains("stoop: recorded"), "{initial}");

    fixture.write("watched", "after!");
    std::fs::OpenOptions::new()
        .write(true)
        .open(&watched)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(modified))
        .unwrap();
    let enabled = [("GITHUB_TEST_NOISE", "fixture"), ("NSC_VM_ID", "fixture")];
    let result = success(&fixture.run_isolated(&argv, &enabled));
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
#[ignore = "removed in Z2"]
fn fake_dynamic_environment_adds_an_unset_name_without_replacing_the_tracer() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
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
#[ignore = "removed in Z2"]
fn hook_observed_appended_git_slot_records_the_supplied_value_and_reuses_it() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let Some(shell) = shell() else { return };
    let emitter = emitter();
    let fixture = ShimFixture::new("hook-generated-git");
    fixture.write(
        "driver.sh",
        "/bin/sh \"$1\" env get GIT_CONFIG_KEY_0\nprintf 'KEY0=%s\\n' \"$GIT_CONFIG_KEY_0\"\n",
    );
    let argv = [
        shell.to_str().unwrap(),
        "driver.sh",
        emitter.to_str().unwrap(),
    ];
    let first = success(&fixture.run_isolated(&argv, &[]));
    assert!(
        first.contains("KEY0=maintenance.auto") && first.contains("stoop: recorded"),
        "{first}"
    );
    let path = fixture.store.join("proofs/shim.json");
    let mut proof: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        proof["proofs"][0]["env"]["GIT_CONFIG_KEY_0"],
        blake3::hash(b"maintenance.auto").to_hex().to_string()
    );
    assert!(proof["proofs"][0]["env_relevance"]["hook_floor"]
        .as_array()
        .unwrap()
        .iter()
        .any(|name| name == "GIT_CONFIG_KEY_0"));
    let second = success(&fixture.run_isolated(&argv, &[]));
    assert!(second.contains("stoop: skip"), "{second}");
    proof["proofs"][0]["env"]["GIT_CONFIG_KEY_0"] = serde_json::json!("u");
    std::fs::write(&path, serde_json::to_vec(&proof).unwrap()).unwrap();
    let old = success(&fixture.run_isolated(&argv, &[]));
    assert!(
        old.contains("env `GIT_CONFIG_KEY_0` changed (added)"),
        "{old}"
    );
    assert!(old.contains("stoop: recorded"), "{old}");
    let repaired = success(&fixture.run_isolated(&argv, &[]));
    assert!(repaired.contains("stoop: skip"), "{repaired}");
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
set -eu
/bin/sh "$1" env get GITHUB_GOOD_CONTROL
sync=true
[ "$2" = async ] && sync=false
file=$STOOP_SHIM_EVENTS/1-0123456789abcdef.ndjson
set -C
: > "$file"
set +C
hello='{"t":"hello","v":1,"run":"'"$STOOP_SHIM_RUN"'","rt":"fake","rtv":"1","pid":1,"ppid":0,"inst":"0123456789abcdef","sync":'"$sync"',"seq":0}'
if [ "$2" = truncated ]; then
  printf '%s' "$hello" >> "$file"
else
  printf '%s\n' "$hello" >> "$file"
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
#[ignore = "removed in Z2"]
fn received_descriptor_keeps_leased_runtime_hooks() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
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
#[ignore = "removed in Z2"]
fn received_descriptor_with_tmpfs_hook_home_names_tmpfs() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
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
#[ignore = "removed in Z2"]
fn tmpfs_hook_home_without_descriptor_reception_still_records() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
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
#[ignore = "removed in Z2"]
fn in_flight_writable_hook_descriptor_refuses_recording() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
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
#[ignore = "removed in Z2"]
fn nested_seccomp_filters_refuse_hook_recording() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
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
#[ignore = "removed in Z2"]
fn linux_complete_prefix_truncation_refuses_recording() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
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

#[cfg(unix)]
#[test]
fn fake_empty_stream_refuses_recording() {
    let Some(shell) = shell() else { return };
    let fixture = ShimFixture::new("empty-stream");
    fixture.write(
        "driver.sh",
        r#"#!/bin/sh
set -eu
set -C
: > "$STOOP_SHIM_EVENTS/$$-0123456789abcdef.ndjson"
set +C
echo "STREAM_PID=$$"
"#,
    );
    let argv = [shell.to_str().unwrap(), "driver.sh"];
    let text = success(&fixture.run(&argv, &[]));
    let pid = text
        .lines()
        .find_map(|line| line.strip_prefix("STREAM_PID="))
        .unwrap();
    assert!(
        text.contains("not recorded")
            && text.contains(&format!(
                "the event stream of process {pid} has no opening record"
            )),
        "{text}"
    );
    assert!(!fixture.store.join("proofs/shim.json").exists(), "{text}");
}

#[cfg(unix)]
#[test]
#[ignore = "removed in Z2"]
fn fake_hello_only_synchronous_stream_records_and_skips() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let Some(shell) = shell() else { return };
    let fixture = ShimFixture::new("hello-only-stream");
    fixture.write(
        "driver.sh",
        r#"#!/bin/sh
set -eu
file="$STOOP_SHIM_EVENTS/$$-0123456789abcdef.ndjson"
set -C
: > "$file"
set +C
printf '{"t":"hello","v":2,"run":"%s","rt":"fake","rtv":"1","pid":%s,"ppid":0,"inst":"0123456789abcdef","sync":true,"seq":0}\n' "$STOOP_SHIM_RUN" "$$" >> "$file"
echo HELLO_ONLY_EXECUTED
"#,
    );
    let argv = [shell.to_str().unwrap(), "driver.sh"];
    let first = success(&fixture.run(&argv, &[]));
    assert!(
        first.contains("HELLO_ONLY_EXECUTED") && first.contains("stoop: recorded"),
        "{first}"
    );
    let second = success(&fixture.run(&argv, &[]));
    assert!(
        second.contains("stoop: skip") && !second.contains("HELLO_ONLY_EXECUTED"),
        "{second}"
    );
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
#[ignore = "removed in Z2"]
fn forced_fake_recordings_keep_their_identity_and_refuse_scratch_destruction() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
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
    let digest = proof_digest::model_proof_digest(&first["proofs"][0]);
    let second_output = success(&fixture.run(&argv, &force));
    assert!(second_output.contains("stoop: recorded"), "{second_output}");
    let second: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&proof_path).unwrap()).unwrap();
    assert_eq!(second["proofs"].as_array().unwrap().len(), 1, "{second}");
    assert_eq!(
        proof_digest::model_proof_digest(&second["proofs"][0]),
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
        proof_digest::model_proof_digest(&retained["proofs"][0]),
        digest
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "removed in Z2"]
fn linux_scratch_destructive_operations_refuse_recording() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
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
#[ignore = "removed in Z2"]
fn linux_ftruncate_through_external_hard_link_refuses_recording() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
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
#[ignore = "removed in Z2"]
fn fake_reads_inside_the_launch_run_folder_are_ignored() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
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
#[ignore = "removed in Z2"]
fn ordinary_file_linked_from_run_folder_remains_an_input() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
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
#[ignore = "removed in Z2"]
fn fake_install_tampering_refuses_recording() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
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
#[ignore = "removed in Z2"]
fn fake_ignore_env_overrides_observed_and_force_overrides_ignore() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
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
#[ignore = "removed in Z2"]
fn ignored_hook_name_must_be_bound_when_it_becomes_included() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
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
#[ignore = "removed in Z2"]
fn enumeration_respects_ignored_and_included_names() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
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
#[ignore = "removed in Z2"]
fn hook_enumeration_blocks_older_unhooked_proofs_and_binds_runner_names() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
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
#[ignore = "removed in Z2"]
fn explicitly_mentioned_stoop_shim_controls_count() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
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
    if support::windows_overlay_supported() {
        return;
    }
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

#[cfg(target_os = "linux")]
#[test]
#[ignore = "removed in Z2"]
fn linux_anonymous_temporary_files_keep_a_hooked_recording() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let Some(python) = require("fake", "python3") else {
        return;
    };
    let fixture = ShimFixture::new("anonymous-temporary-files");
    let temp = fixture.root.parent().unwrap().join("tmp");
    std::fs::create_dir(&temp).unwrap();
    fixture.write(
        "driver.py",
        r##"import os, re, stat, tempfile
anonymous = re.compile(r"/#[0-9]+ \(deleted\)$")
for directory in (tempfile.gettempdir(), os.getcwd()):
    with tempfile.TemporaryFile(dir=directory) as handle:
        target = os.readlink("/proc/self/fd/%d" % handle.fileno())
        info = os.fstat(handle.fileno())
        assert anonymous.search(target), target
        assert stat.S_ISREG(info.st_mode) and info.st_nlink == 0
        handle.write(b"captured")
        handle.flush()
        handle.truncate(0)
print("ANONYMOUS_TMPFILES=2")
"##,
    );
    let argv = [python.to_str().unwrap(), "driver.py"];
    let env = [
        ("TMPDIR", temp.to_str().unwrap()),
        ("PYTHONDONTWRITEBYTECODE", "1"),
    ];
    let first = success(&fixture.run(&argv, &env));
    assert!(
        first.contains("ANONYMOUS_TMPFILES=2")
            && first.contains("stoop: recorded")
            && !first.contains("runtime hook evidence"),
        "{first}"
    );
    let explanation = fixture.explain(&argv, &env);
    assert!(explanation.contains("stoop: skip shim:"), "{explanation}");
    let repeated = success(&fixture.run(&argv, &env));
    assert!(
        repeated.contains("stoop: skip shim:") && !repeated.contains("ANONYMOUS_TMPFILES=2"),
        "{repeated}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_pytest_fd_capture_keeps_a_hooked_recording() {
    let Some(_python) = require("fake", "python3") else {
        return;
    };
    let Some(pytest) = require("pytest", "pytest") else {
        return;
    };
    let fixture = ShimFixture::new("pytest-anonymous-fd-capture");
    let temp = fixture.root.parent().unwrap().join("tmp");
    std::fs::create_dir(&temp).unwrap();
    fixture.write(
        "test_capture.py",
        r##"import os, re, stat

def test_stdout_is_captured_in_an_anonymous_file():
    target = os.readlink("/proc/self/fd/1")
    info = os.fstat(1)
    assert re.search(r"/#[0-9]+ \(deleted\)$", target), target
    assert stat.S_ISREG(info.st_mode) and info.st_nlink == 0
    print("captured by pytest")
"##,
    );
    let argv = [
        pytest.to_str().unwrap(),
        "-q",
        "-p",
        "no:cacheprovider",
        "test_capture.py",
    ];
    let env = [
        ("TMPDIR", temp.to_str().unwrap()),
        ("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1"),
        ("PYTEST_ADDOPTS", ""),
        ("PYTHONDONTWRITEBYTECODE", "1"),
    ];
    let first = success(&fixture.run(&argv, &env));
    assert!(
        first.contains("1 passed")
            && first.contains("stoop: recorded")
            && !first.contains("runtime hook evidence"),
        "{first}"
    );
    let explanation = fixture.explain(&argv, &env);
    assert!(explanation.contains("stoop: skip shim:"), "{explanation}");
    let repeated = success(&fixture.run(&argv, &env));
    assert!(
        repeated.contains("stoop: skip shim:") && !repeated.contains("1 passed"),
        "{repeated}"
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "removed in Z2"]
fn linux_failed_tmpfile_opens_keep_a_hooked_recording() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let Some(python) = require("fake", "python3") else {
        return;
    };
    let fixture = ShimFixture::new("failed-anonymous-opens");
    fixture.write(
        "driver.py",
        r#"import errno, os
for name, path, flags, expected in (
    ("missing", "missing-dir", os.O_TMPFILE | os.O_WRONLY, errno.ENOENT),
    ("not-a-directory", "driver.py", os.O_TMPFILE | os.O_WRONLY, errno.ENOTDIR),
    ("read-only", ".", os.O_TMPFILE | os.O_RDONLY, errno.EINVAL),
):
    try:
        os.close(os.open(path, flags, 0o600))
    except OSError as error:
        if error.errno != expected:
            raise
        print("FAILED=" + name)
    else:
        raise SystemExit(name + " unexpectedly created an anonymous file")
"#,
    );
    let argv = [python.to_str().unwrap(), "driver.py"];
    let text = success(&fixture.run(&argv, &[("PYTHONDONTWRITEBYTECODE", "1")]));
    for case in ["missing", "not-a-directory", "read-only"] {
        assert!(text.contains(&format!("FAILED={case}")), "{text}");
    }
    assert!(
        text.contains("stoop: recorded") && !text.contains("runtime hook evidence"),
        "{text}"
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "removed in Z2"]
fn linux_anonymous_file_linked_into_the_hook_install_refuses_recording() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    use std::io::{self, Read, Write};
    use std::net::Shutdown;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::time::Duration;

    fn rendezvous(socket: &mut UnixStream, install: &Path) -> io::Result<bool> {
        let mut message = [0];
        socket.read_exact(&mut message)?;
        if message != *b"R" {
            return Err(io::Error::other("expected driver readiness"));
        }
        std::fs::set_permissions(install, std::fs::Permissions::from_mode(0o700))?;
        socket.write_all(b"G")?;
        socket.read_exact(&mut message)?;
        if message != *b"L" {
            return Err(io::Error::other(
                "expected completed anonymous-file operation",
            ));
        }
        let planted = install.join("planted");
        let existed = match std::fs::read(&planted) {
            Ok(contents) if contents == b"planted by an anonymous file\n" => {
                std::fs::remove_file(&planted)?;
                true
            }
            Ok(_) => return Err(io::Error::other("linked file contained unexpected bytes")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error),
        };
        std::fs::set_permissions(install, std::fs::Permissions::from_mode(0o500))?;
        socket.write_all(b"D")?;
        Ok(existed)
    }

    fn restore_install(install: &Path) -> io::Result<()> {
        let planted = install.join("planted");
        let cleanup = match std::fs::symlink_metadata(&planted) {
            Ok(_) => std::fs::set_permissions(install, std::fs::Permissions::from_mode(0o700))
                .and_then(|()| std::fs::remove_file(&planted)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        };
        let restored = std::fs::set_permissions(install, std::fs::Permissions::from_mode(0o500));
        cleanup.and(restored)
    }

    let Some(python) = require("fake", "python3") else {
        return;
    };
    for (variant, should_link) in [("tmpfile-only", false), ("link", true)] {
        let fixture = ShimFixture::new(variant);
        fixture.write("warm.py", "print('warm')\n");
        let env = [("PYTHONDONTWRITEBYTECODE", "1")];
        let warm = success(&fixture.run(&[python.to_str().unwrap(), "warm.py"], &env));
        assert!(warm.contains("stoop: recorded"), "{warm}");
        let installs: Vec<_> = std::fs::read_dir(&fixture.home)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("v1-")
            })
            .collect();
        assert_eq!(installs.len(), 1, "unexpected installs: {installs:?}");
        let install = &installs[0];
        assert_eq!(
            std::fs::metadata(install).unwrap().permissions().mode() & 0o777,
            0o500
        );
        fixture.write(
            "driver.py",
            r#"import ctypes, os, select, stat, sys
variant, install, sock = sys.argv[1], sys.argv[2], int(sys.argv[3])

def receive(expected):
    poll = select.poll()
    poll.register(sock, select.POLLIN)
    if not poll.poll(60000) or os.read(sock, 1) != expected:
        raise RuntimeError("timed out or received an invalid harness response")

os.write(sock, b"R")
receive(b"G")
fd = os.open(install, os.O_TMPFILE | os.O_WRONLY, 0o600)
info = os.fstat(fd)
assert stat.S_ISREG(info.st_mode) and info.st_nlink == 0
os.write(fd, b"planted by an anonymous file\n")
if variant == "link":
    destination = os.path.join(install, "planted")
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.linkat(fd, b"", -100, os.fsencode(destination), 0x1000) != 0:
        raise OSError(ctypes.get_errno(), "linkat AT_EMPTY_PATH")
    linked = os.stat(destination)
    assert (linked.st_dev, linked.st_ino) == (info.st_dev, info.st_ino)
    assert linked.st_nlink == 1
os.close(fd)
os.write(sock, b"L")
receive(b"D")
print("EXERCISED=" + variant)
"#,
        );
        let (mut harness, child) = UnixStream::pair().unwrap();
        harness
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        harness
            .set_write_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        let child_fd = child.as_raw_fd();
        let child_fd_text = child_fd.to_string();
        let argv = [
            python.to_str().unwrap(),
            "driver.py",
            variant,
            install.to_str().unwrap(),
            child_fd_text.as_str(),
        ];
        let (interaction, restoration, output) = std::thread::scope(|scope| {
            let run = scope.spawn(|| fixture.run_with_fd(&argv, &env, child_fd));
            let interaction = rendezvous(&mut harness, install);
            let restoration = if interaction.is_err() {
                let _ = harness.shutdown(Shutdown::Both);
                restore_install(install)
            } else {
                Ok(())
            };
            let output = run.join().expect("fixture runner panicked");
            (interaction, restoration, output)
        });
        restoration.expect("restore hook install after failed rendezvous");
        let existed = interaction.unwrap_or_else(|error| {
            panic!(
                "{variant}: harness rendezvous failed: {error}; {}",
                output_text(&output)
            )
        });
        let text = success(&output);
        assert_eq!(existed, should_link, "{variant}: {text}");
        assert!(text.contains(&format!("EXERCISED={variant}")), "{text}");
        if should_link {
            assert!(
                text.contains("not recorded")
                    && text
                        .contains("runtime hook evidence: a command changed stoop's runtime hooks"),
                "{text}"
            );
        } else {
            assert!(
                text.contains("stoop: recorded") && !text.contains("runtime hook evidence"),
                "{text}"
            );
        }
        assert_eq!(
            std::fs::metadata(install).unwrap().permissions().mode() & 0o777,
            0o500
        );
        assert!(!install.join("planted").exists(), "{variant}: {text}");
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "removed in Z2"]
fn linux_anonymous_file_linked_to_an_unresolvable_destination_refuses_recording() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    use std::ffi::CString;
    use std::fs::File;
    use std::os::fd::{AsRawFd, FromRawFd};

    struct DeepDirectories {
        directories: Vec<File>,
        component: CString,
    }

    impl Drop for DeepDirectories {
        fn drop(&mut self) {
            if let Some(last) = self.directories.last() {
                // SAFETY: these descriptors and NUL-terminated names belong to this fixture.
                unsafe {
                    libc::unlinkat(last.as_raw_fd(), c"planted".as_ptr(), 0);
                }
            }
            for pair in self.directories.windows(2).rev() {
                // SAFETY: each parent descriptor remains open until the cleanup completes.
                unsafe {
                    libc::unlinkat(
                        pair[0].as_raw_fd(),
                        self.component.as_ptr(),
                        libc::AT_REMOVEDIR,
                    );
                }
            }
        }
    }

    let Some(python) = require("fake", "python3") else {
        return;
    };
    let fixture = ShimFixture::new("unresolvable-anonymous-link");
    let outside = fixture.root.parent().unwrap().join("deep");
    std::fs::create_dir(&outside).unwrap();
    let mut deep = DeepDirectories {
        directories: vec![File::open(&outside).unwrap()],
        component: CString::new("d".repeat(200)).unwrap(),
    };
    let mut length = outside.as_os_str().as_encoded_bytes().len();
    while length <= libc::PATH_MAX as usize + 256 {
        let parent = deep.directories.last().unwrap().as_raw_fd();
        // SAFETY: parent is an open fixture directory and component is NUL-terminated.
        let result = unsafe { libc::mkdirat(parent, deep.component.as_ptr(), 0o700) };
        assert_eq!(result, 0, "mkdirat: {}", std::io::Error::last_os_error());
        // SAFETY: the newly created directory remains reachable through parent.
        let fd = unsafe {
            libc::openat(
                parent,
                deep.component.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            // SAFETY: remove the directory whose open failed before unwinding.
            unsafe { libc::unlinkat(parent, deep.component.as_ptr(), libc::AT_REMOVEDIR) };
            panic!("openat: {error}");
        }
        // SAFETY: openat returned a new owned descriptor.
        deep.directories.push(unsafe { File::from_raw_fd(fd) });
        length += 201;
    }
    let destination_fd = deep.directories.last().unwrap().as_raw_fd();
    let error = std::fs::read_link(format!("/proc/self/fd/{destination_fd}")).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ENAMETOOLONG), "{error}");
    fixture.write(
        "driver.py",
        r#"import ctypes, os, stat, sys
fd = os.open(sys.argv[1], os.O_TMPFILE | os.O_WRONLY, 0o600)
info = os.fstat(fd)
assert stat.S_ISREG(info.st_mode) and info.st_nlink == 0
os.write(fd, b"x")
libc = ctypes.CDLL(None, use_errno=True)
if libc.linkat(fd, b"", int(sys.argv[2]), b"planted", 0x1000) != 0:
    raise OSError(ctypes.get_errno(), "linkat AT_EMPTY_PATH")
os.close(fd)
print("LINKED=unresolvable")
"#,
    );
    let fd_text = destination_fd.to_string();
    let argv = [
        python.to_str().unwrap(),
        "driver.py",
        outside.to_str().unwrap(),
        fd_text.as_str(),
    ];
    let text =
        success(&fixture.run_with_fd(&argv, &[("PYTHONDONTWRITEBYTECODE", "1")], destination_fd));
    assert!(
        text.contains("LINKED=unresolvable")
            && text.contains("not recorded")
            && text.contains("could not resolve a relative path"),
        "{text}"
    );
    let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: metadata points to writable storage and the directory descriptor remains open.
    let result = unsafe {
        libc::fstatat(
            destination_fd,
            c"planted".as_ptr(),
            metadata.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    assert_eq!(result, 0, "fstatat: {}", std::io::Error::last_os_error());
    // SAFETY: a successful fstatat initialized the entire stat structure.
    let metadata = unsafe { metadata.assume_init() };
    assert_eq!(metadata.st_size, 1, "unexpected linked file size");
}

#[cfg(target_os = "macos")]
fn macos_reconciliation_fixture(case: &str) -> (ShimFixture, Vec<String>) {
    let fixture = ShimFixture::new(case);
    fixture.write(
        "driver.sh",
        r#"#!/bin/sh
set -eu
file="$STOOP_SHIM_EVENTS/1-0123456789abcdef.ndjson"
hello='{"t":"hello","v":1,"run":"'"$STOOP_SHIM_RUN"'","rt":"fake","rtv":"1","pid":1,"ppid":0,"inst":"0123456789abcdef","sync":true,"seq":0}'
case "$1" in
  alias-*)
    /bin/ln -s "$STOOP_SHIM_EVENTS" ../events-alias
    file=../events-alias/1-0123456789abcdef.ndjson
    ;;
esac
case "$1" in
  hard-link)
    printf '%s\n' "$hello" > outside-stream
    /bin/ln outside-stream "$file"
    /bin/rm outside-stream
    ;;
  *)
    set -C
    : > "$file"
    set +C
    printf '%s\n' "$hello" >> "$file"
    case "$1" in
      hello|alias-only)
        ;;
      deleted)
        /bin/rm "$file"
        ;;
      truncated|alias-truncated)
        : > "$file"
        printf '%s\n' "$hello" >> "$file"
        ;;
      external-link)
        /bin/ln "$file" external-stream
        [ "$(/usr/bin/stat -f %l "$file")" -eq 2 ]
        /bin/rm external-stream
        [ ! -e external-stream ]
        ;;
      fd-duplicate-append|fd-duplicate-ftruncate|append-pwrite|append-mmap|anonymous-mmap|unknown-file-mmap|linkat-nofollow|linkat-follow|shm-shared-write|shm-reused-fileport|shm-exec-reuse|shm-after-thread|shm-read-after-thread|dup-mmap)
        ./scratch-syscall "$1" "$file"
        ;;
      *)
        exit 1
        ;;
    esac
    ;;
esac
if [ "$1" != deleted ]; then
  [ "$(/usr/bin/stat -f %l "$file")" -eq 1 ]
  if [ "$1" = fd-duplicate-append ]; then
    [ "$(/bin/cat "$file")" = "$(printf '%s\n%s\n' "$hello" '{"t":"bye","seq":1}')" ]
    [ "$(/usr/bin/wc -l < "$file")" -eq 2 ]
  else
    [ "$(/bin/cat "$file")" = "$hello" ]
    [ "$(/usr/bin/wc -l < "$file")" -eq 1 ]
  fi
fi
printf 'EXERCISED=%s\n' "$1"
"#,
    );
    if matches!(
        case,
        "fd-duplicate-append"
            | "fd-duplicate-ftruncate"
            | "append-pwrite"
            | "append-mmap"
            | "anonymous-mmap"
            | "unknown-file-mmap"
            | "linkat-nofollow"
            | "linkat-follow"
            | "shm-shared-write"
            | "shm-reused-fileport"
            | "shm-exec-reuse"
            | "shm-after-thread"
            | "shm-read-after-thread"
            | "dup-mmap"
    ) {
        fixture.write(
            "scratch-syscall.c",
            r#"#include <fcntl.h>
#include <errno.h>
#include <stdio.h>
#include <mach/mach.h>
#include <pthread.h>
#include <sys/fileport.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static void require(int condition, const char *operation) {
    if (!condition) {
        perror(operation);
        exit(1);
    }
}

static int new_shared_memory(void) {
    char name[64];
    require(snprintf(name, sizeof(name), "/stoop-%ld", (long)getpid()) > 0, "shared memory name");
    int fd = shm_open(name, O_CREAT | O_EXCL | O_RDWR, 0600);
    require(fd >= 0, "open shared memory");
    require(shm_unlink(name) == 0, "unlink shared memory name");
    return fd;
}

static void rewrite_mapping(int fd, size_t size) {
    void *mapping = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    require(mapping != MAP_FAILED, "map shared descriptor");
    volatile char *bytes = (volatile char *)mapping;
    char first = bytes[0];
    bytes[0] = first;
    require(msync(mapping, size, MS_SYNC) == 0, "sync shared descriptor");
    require(munmap(mapping, size) == 0, "unmap shared descriptor");
}

static void *observe_thread(void *unused) {
    (void)unused;
    int fd = open("/dev/null", O_RDONLY);
    require(fd >= 0, "thread syscall");
    require(close(fd) == 0, "thread close");
    return NULL;
}

int main(int argc, char **argv) {
    require(argc == 3 || (argc == 4 && strcmp(argv[1], "after-exec-fileport") == 0), "arguments");
    int fd = open(argv[2], O_RDWR | O_APPEND);
    require(fd >= 0, "open append descriptor");
    int flags = fcntl(fd, F_GETFL);
    require(flags >= 0 && (flags & O_APPEND), "append flag");

    struct stat before, after;
    require(fstat(fd, &before) == 0 && before.st_nlink == 1, "initial stat");
    char original[4096], expected[4096], restored[4096];
    require(before.st_size > 0 && before.st_size <= (off_t)sizeof(original), "stream size");
    size_t size = (size_t)before.st_size;
    require(pread(fd, original, size, 0) == (ssize_t)size, "read original stream");
    memcpy(expected, original, size);

    if (strcmp(argv[1], "shm-shared-write") == 0) {
        int shared = new_shared_memory();
        require(ftruncate(shared, 4096) == 0, "size shared memory");
        int duplicate = dup(shared);
        int duplicate2 = dup2(shared, 64);
        int duplicate_cloexec = fcntl(shared, F_DUPFD_CLOEXEC, 80);
        require(duplicate >= 0 && duplicate2 == 64 && duplicate_cloexec >= 80, "duplicate shared memory");
        int descriptors[] = { shared, duplicate, duplicate2, duplicate_cloexec };
        for (size_t i = 0; i < sizeof(descriptors) / sizeof(descriptors[0]); i++) {
            void *mapping = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, descriptors[i], 0);
            require(mapping != MAP_FAILED, "map shared memory");
            ((volatile char *)mapping)[0] = (char)('a' + i);
            require(munmap(mapping, 4096) == 0, "unmap shared memory");
            require(close(descriptors[i]) == 0, "close shared memory descriptor");
        }
    } else if (strcmp(argv[1], "shm-after-thread") == 0 ||
               strcmp(argv[1], "shm-read-after-thread") == 0) {
        int shared = new_shared_memory();
        require(ftruncate(shared, 4096) == 0, "size shared memory");
        pthread_t thread;
        require(pthread_create(&thread, NULL, observe_thread, NULL) == 0, "create thread");
        require(pthread_join(thread, NULL) == 0, "join thread");
        if (strcmp(argv[1], "shm-read-after-thread") == 0) {
            void *mapping = mmap(NULL, 4096, PROT_READ, MAP_SHARED, shared, 0);
            require(mapping != MAP_FAILED, "map read-only shared memory");
            require(((volatile char *)mapping)[0] == 0, "read shared memory");
            require(munmap(mapping, 4096) == 0, "unmap read-only shared memory");
        } else {
            rewrite_mapping(shared, 4096);
        }
        require(close(shared) == 0, "close shared memory descriptor");
    } else if (strcmp(argv[1], "shm-exec-reuse") == 0) {
        int shared = new_shared_memory();
        char number[32];
        require(snprintf(number, sizeof(number), "%d", shared) > 0, "descriptor number");
        require(close(fd) == 0, "close stream before exec");
        execl("./scratch-syscall", "scratch-syscall", "after-exec-fileport", argv[2], number, (char *)NULL);
        require(0, "exec descriptor fixture");
    } else if (strcmp(argv[1], "shm-reused-fileport") == 0 ||
               strcmp(argv[1], "after-exec-fileport") == 0) {
        int expected;
        if (strcmp(argv[1], "shm-reused-fileport") == 0) {
            expected = new_shared_memory();
            require(close(expected) == 0, "close shared memory descriptor");
        } else {
            expected = atoi(argv[3]);
            errno = 0;
            require(fcntl(expected, F_GETFD) == -1 && errno == EBADF, "exec closed shared descriptor");
        }
        fileport_t port = FILEPORT_NULL;
        require(fileport_makeport(fd, &port) == 0, "make fileport");
        int reused = fileport_makefd(port);
        require(reused == expected, "fileport reused shared descriptor number");
        rewrite_mapping(reused, size);
        require(close(reused) == 0, "close fileport descriptor");
        require(mach_port_deallocate(mach_task_self(), port) == KERN_SUCCESS, "release fileport");
        if (strcmp(argv[1], "after-exec-fileport") == 0) {
            printf("SYSCALL_OK=shm-exec-reuse\n");
        }
    } else if (strcmp(argv[1], "dup-mmap") == 0) {
        int duplicate = dup(fd);
        require(duplicate >= 0, "duplicate stream descriptor");
        rewrite_mapping(duplicate, size);
        require(close(duplicate) == 0, "close duplicated stream descriptor");
    } else if (strcmp(argv[1], "fd-duplicate-ftruncate") == 0 ||
               strcmp(argv[1], "fd-duplicate-append") == 0) {
        char path[64];
        require(snprintf(path, sizeof(path), "/dev/fd/%d", fd) > 0, "descriptor path");
        int duplicate = open(path, O_RDWR);
        require(duplicate >= 0, "open descriptor alias");
        struct stat alias;
        require(fstat(duplicate, &alias) == 0 && alias.st_dev == before.st_dev &&
                alias.st_ino == before.st_ino, "descriptor alias identity");
        flags = fcntl(duplicate, F_GETFL);
        require(flags >= 0 && (flags & O_APPEND), "descriptor alias append flag");
        if (strcmp(argv[1], "fd-duplicate-ftruncate") == 0) {
            require(ftruncate(duplicate, 0) == 0, "ftruncate descriptor alias");
            require(write(duplicate, original, size) == (ssize_t)size, "restore stream");
        } else {
            const char bye[] = "{\"t\":\"bye\",\"seq\":1}\n";
            size_t extra = sizeof(bye) - 1;
            require(size + extra <= sizeof(expected), "appended stream size");
            require(write(duplicate, bye, extra) == (ssize_t)extra, "append through descriptor alias");
            memcpy(expected + size, bye, extra);
            size += extra;
        }
        require(close(duplicate) == 0, "close descriptor alias");
    } else if (strcmp(argv[1], "append-pwrite") == 0) {
        require(pwrite(fd, original, 1, 0) == 1, "pwrite append descriptor");
    } else if (strcmp(argv[1], "append-mmap") == 0) {
        void *mapping = mmap(NULL, size, PROT_READ, MAP_SHARED, fd, 0);
        require(mapping != MAP_FAILED, "map shared stream");
        require(mprotect(mapping, size, PROT_READ | PROT_WRITE) == 0, "make mapping writable");
        ((char *)mapping)[0] = original[0];
        require(msync(mapping, size, MS_SYNC) == 0, "sync mapped stream");
        require(munmap(mapping, size) == 0, "unmap stream");
    } else if (strcmp(argv[1], "anonymous-mmap") == 0 ||
               strcmp(argv[1], "unknown-file-mmap") == 0) {
        int anonymous = strcmp(argv[1], "anonymous-mmap") == 0;
        int flags = MAP_SHARED | (anonymous ? MAP_ANON : 0);
        void *mapping = mmap(NULL, size, PROT_READ | PROT_WRITE, flags, 0, 0);
        require(mapping != MAP_FAILED, "map inherited descriptor");
        volatile char *bytes = (volatile char *)mapping;
        char first = bytes[0];
        bytes[0] = first;
        require(munmap(mapping, size) == 0, "unmap inherited descriptor");
    } else if (strcmp(argv[1], "linkat-nofollow") == 0 ||
               strcmp(argv[1], "linkat-follow") == 0) {
        int follow = strcmp(argv[1], "linkat-follow") == 0;
        require(symlink(argv[2], "stream-symlink") == 0, "create source symlink");
        require(linkat(AT_FDCWD, "stream-symlink", AT_FDCWD, "linked-copy",
                       follow ? AT_SYMLINK_FOLLOW : 0) == 0, "linkat source");
        struct stat linked;
        require(lstat("linked-copy", &linked) == 0, "stat linked source");
        if (follow) {
            require(S_ISREG(linked.st_mode) && linked.st_ino == before.st_ino, "followed source");
            require(unlink("linked-copy") == 0, "remove hard link");
        } else {
            require(S_ISLNK(linked.st_mode), "unfollowed source");
        }
    } else {
        require(0, "unknown operation");
    }

    require(fstat(fd, &after) == 0 && after.st_nlink == 1 &&
            after.st_size == (off_t)size, "final stat");
    require(pread(fd, restored, size, 0) == (ssize_t)size &&
            memcmp(expected, restored, size) == 0, "final stream contents");
    require(close(fd) == 0, "close append descriptor");
    printf("SYSCALL_OK=%s\n", argv[1]);
    return 0;
}
"#,
        );
        let output = std::process::Command::new("cc")
            .arg(fixture.root.join("scratch-syscall.c"))
            .arg("-o")
            .arg(fixture.root.join("scratch-syscall"))
            .output()
            .expect("compile scratch syscall helper");
        assert!(output.status.success(), "{}", output_text(&output));
    }
    (fixture, vec!["driver.sh".into(), case.into()])
}

#[cfg(target_os = "macos")]
#[test]
fn macos_hello_only_stream_records_then_skips() {
    let Some(shell) = shell() else { return };
    let (fixture, args) = macos_reconciliation_fixture("hello");
    let argv = [shell.to_str().unwrap(), args[0].as_str(), args[1].as_str()];
    let first = success(&fixture.run(&argv, &[]));
    assert!(
        first.contains("EXERCISED=hello") && first.contains("stoop: recorded"),
        "{first}"
    );
    let second = success(&fixture.run(&argv, &[]));
    assert!(
        second.contains("stoop: skip") && !second.contains("EXERCISED=hello"),
        "{second}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_stream_through_directory_alias_records() {
    let Some(shell) = shell() else { return };
    let (fixture, args) = macos_reconciliation_fixture("alias-only");
    let argv = [shell.to_str().unwrap(), args[0].as_str(), args[1].as_str()];
    let text = success(&fixture.run(&argv, &[]));
    assert!(
        text.contains("EXERCISED=alias-only") && text.contains("stoop: recorded"),
        "{text}"
    );
    assert!(fixture.store.join("proofs/shim.json").exists(), "{text}");
}

#[cfg(target_os = "macos")]
#[test]
fn macos_append_through_dev_fd_duplicate_records() {
    let Some(shell) = shell() else { return };
    let (fixture, args) = macos_reconciliation_fixture("fd-duplicate-append");
    let argv = [shell.to_str().unwrap(), args[0].as_str(), args[1].as_str()];
    let text = success(&fixture.run(&argv, &[]));
    assert!(
        text.contains("SYSCALL_OK=fd-duplicate-append")
            && text.contains("EXERCISED=fd-duplicate-append")
            && text.contains("stoop: recorded")
            && !text.contains("runtime hook evidence:"),
        "{text}"
    );
    assert!(fixture.store.join("proofs/shim.json").exists(), "{text}");
}

#[cfg(target_os = "macos")]
fn macos_refuses_scratch_case(case: &str) {
    let Some(shell) = shell() else { return };
    let (fixture, args) = macos_reconciliation_fixture(case);
    let argv = [shell.to_str().unwrap(), args[0].as_str(), args[1].as_str()];
    let text = success(&fixture.run(&argv, &[]));
    assert!(
        text.contains(&format!("EXERCISED={case}"))
            && text.contains("not recorded")
            && text.contains("runtime hook evidence:"),
        "{case}: {text}"
    );
    if matches!(
        case,
        "truncated"
            | "alias-truncated"
            | "external-link"
            | "fd-duplicate-ftruncate"
            | "append-pwrite"
            | "append-mmap"
            | "dup-mmap"
            | "linkat-follow"
    ) {
        assert!(
            text.contains("a command destructively changed runtime hook scratch"),
            "{text}"
        );
    }
    if matches!(
        case,
        "fd-duplicate-ftruncate" | "append-pwrite" | "append-mmap" | "dup-mmap" | "linkat-follow"
    ) {
        assert!(text.contains(&format!("SYSCALL_OK={case}")), "{text}");
    }
    assert!(!fixture.store.join("proofs/shim.json").exists(), "{text}");
}

#[cfg(unix)]
#[test]
#[ignore = "removed in Z2"]
fn fake_lost_beacon_refuses_recording() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let Some(shell) = shell() else { return };
    let fixture = ShimFixture::new("fake-lost-beacon");
    fixture.write(
        "driver.sh",
        "/bin/sh \"$1\" env get GITHUB_STOOP_PROBE\necho BEACON_EXECUTED\n",
    );
    let emitter = emitter();
    let argv = [
        shell.to_str().unwrap(),
        "driver.sh",
        emitter.to_str().unwrap(),
    ];
    let text = success(&fixture.run(&argv, &[("STOOP_SHIM_FAULT", "fake-beacon")]));
    assert!(
        text.contains("BEACON_EXECUTED")
            && text.contains("not recorded")
            && text.contains("runtime hook evidence: the fake hook reported lost evidence"),
        "{text}"
    );
    assert!(!fixture.store.join("proofs/shim.json").exists(), "{text}");
}

#[cfg(target_os = "macos")]
#[test]
fn macos_deleted_stream_is_not_recorded() {
    macos_refuses_scratch_case("deleted");
}

#[cfg(target_os = "macos")]
#[test]
fn macos_stream_hard_linked_into_events_is_not_recorded() {
    macos_refuses_scratch_case("hard-link");
}

#[cfg(target_os = "macos")]
#[test]
fn macos_truncated_and_restored_stream_is_not_recorded() {
    macos_refuses_scratch_case("truncated");
}

#[cfg(target_os = "macos")]
#[test]
fn macos_stream_truncated_through_directory_alias_is_not_recorded() {
    macos_refuses_scratch_case("alias-truncated");
}

#[cfg(target_os = "macos")]
#[test]
fn macos_creating_external_hard_link_to_stream_is_not_recorded() {
    macos_refuses_scratch_case("external-link");
}

#[cfg(target_os = "macos")]
#[test]
fn macos_ftruncate_through_dev_fd_duplicate_is_not_recorded() {
    macos_refuses_scratch_case("fd-duplicate-ftruncate");
}

#[cfg(target_os = "macos")]
#[test]
fn macos_pwrite_through_append_descriptor_is_not_recorded() {
    macos_refuses_scratch_case("append-pwrite");
}

#[cfg(target_os = "macos")]
#[test]
fn macos_shared_mapping_of_stream_is_not_recorded() {
    macos_refuses_scratch_case("append-mmap");
}

#[cfg(target_os = "macos")]
#[test]
fn macos_writable_shared_memory_and_duplicates_record() {
    let Some(shell) = shell() else { return };
    let (fixture, args) = macos_reconciliation_fixture("shm-shared-write");
    let argv = [shell.to_str().unwrap(), args[0].as_str(), args[1].as_str()];
    let text = success(&fixture.run(&argv, &[]));
    assert!(
        text.contains("SYSCALL_OK=shm-shared-write")
            && text.contains("EXERCISED=shm-shared-write")
            && text.contains("stoop: recorded"),
        "{text}"
    );
    assert!(fixture.store.join("proofs/shim.json").exists(), "{text}");
    let second = success(&fixture.run(&argv, &[]));
    assert!(
        second.contains("stoop: skip") && !second.contains("EXERCISED=shm-shared-write"),
        "{second}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_read_only_shared_mapping_after_second_thread_refuses() {
    let Some(shell) = shell() else { return };
    let (fixture, args) = macos_reconciliation_fixture("shm-read-after-thread");
    let argv = [shell.to_str().unwrap(), args[0].as_str(), args[1].as_str()];
    let text = success(&fixture.run(&argv, &[]));
    assert!(
        text.contains("SYSCALL_OK=shm-read-after-thread")
            && text.contains("EXERCISED=shm-read-after-thread")
            && text.contains("not recorded")
            && text.contains("guard: thread guard: second syscall thread"),
        "{text}"
    );
    assert!(!fixture.store.join("proofs/shim.json").exists(), "{text}");
}

#[cfg(target_os = "macos")]
#[test]
fn macos_shared_mapping_after_second_thread_refuses() {
    let Some(shell) = shell() else { return };
    let (fixture, args) = macos_reconciliation_fixture("shm-after-thread");
    let argv = [shell.to_str().unwrap(), args[0].as_str(), args[1].as_str()];
    let text = success(&fixture.run(&argv, &[]));
    assert!(
        text.contains("SYSCALL_OK=shm-after-thread")
            && text.contains("EXERCISED=shm-after-thread")
            && text.contains("not recorded")
            && text
                .contains("a file was changed through a descriptor the tracer did not see opened"),
        "{text}"
    );
    assert!(!fixture.store.join("proofs/shim.json").exists(), "{text}");
}

#[cfg(target_os = "macos")]
#[test]
fn macos_reused_shared_memory_descriptor_refuses() {
    let Some(shell) = shell() else { return };
    let (fixture, args) = macos_reconciliation_fixture("shm-reused-fileport");
    let argv = [shell.to_str().unwrap(), args[0].as_str(), args[1].as_str()];
    let text = success(&fixture.run(&argv, &[]));
    assert!(
        text.contains("SYSCALL_OK=shm-reused-fileport")
            && text.contains("EXERCISED=shm-reused-fileport")
            && text.contains("not recorded")
            && text
                .contains("a file was changed through a descriptor the tracer did not see opened"),
        "{text}"
    );
    assert!(!fixture.store.join("proofs/shim.json").exists(), "{text}");
}

#[cfg(target_os = "macos")]
#[test]
fn macos_exec_reused_shared_memory_descriptor_refuses() {
    let Some(shell) = shell() else { return };
    let (fixture, args) = macos_reconciliation_fixture("shm-exec-reuse");
    let argv = [shell.to_str().unwrap(), args[0].as_str(), args[1].as_str()];
    let text = success(&fixture.run(&argv, &[]));
    assert!(
        text.contains("SYSCALL_OK=shm-exec-reuse")
            && text.contains("EXERCISED=shm-exec-reuse")
            && text.contains("not recorded")
            && text
                .contains("a file was changed through a descriptor the tracer did not see opened"),
        "{text}"
    );
    assert!(!fixture.store.join("proofs/shim.json").exists(), "{text}");
}

#[cfg(target_os = "macos")]
#[test]
fn macos_duplicated_file_shared_mapping_is_not_recorded() {
    macos_refuses_scratch_case("dup-mmap");
}

#[cfg(target_os = "macos")]
#[test]
fn macos_anonymous_shared_mapping_records() {
    let Some(shell) = shell() else { return };
    let (fixture, args) = macos_reconciliation_fixture("anonymous-mmap");
    let argv = [shell.to_str().unwrap(), args[0].as_str(), args[1].as_str()];
    let text = success(&fixture.run(&argv, &[]));
    assert!(
        text.contains("SYSCALL_OK=anonymous-mmap")
            && text.contains("EXERCISED=anonymous-mmap")
            && text.contains("stoop: recorded"),
        "{text}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_unseen_file_backed_shared_mapping_refuses() {
    let Some(shell) = shell() else { return };
    let (fixture, args) = macos_reconciliation_fixture("unknown-file-mmap");
    let input = fixture.root.join("mapped-stdin");
    std::fs::write(&input, vec![0u8; 4096]).unwrap();
    let input = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(input)
        .unwrap();
    let mut command = crate::support::stoop();
    common::clear_env(&mut command);
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("STOOP_SHIM") {
            command.env_remove(name);
        }
    }
    let output = command
        .current_dir(&fixture.root)
        .stdin(std::process::Stdio::from(input))
        .env("STOOP_STORE", &fixture.store)
        .env("STOOP_SHIM_HOME", &fixture.home)
        .env("STOOP_SHIMS", "fake")
        .env("STOOP_LEARN_VOLATILE", "0")
        .env_remove("GITHUB_STOOP_PROBE")
        .env_remove("STOOP_TEST_TRACE_DROP")
        .args(["run", "--root", ".", "--key", "shim", "--"])
        .args([
            "/bin/sh",
            "-c",
            "\"$@\"; status=$?; exit \"$status\"",
            "shim-test",
        ])
        .arg(shell)
        .args([args[0].as_str(), args[1].as_str()])
        .output()
        .expect("run inherited mapping fixture");
    let text = success(&output);
    assert!(
        text.contains("SYSCALL_OK=unknown-file-mmap")
            && text.contains("EXERCISED=unknown-file-mmap")
            && text.contains("not recorded")
            && text
                .contains("a file was changed through a descriptor the tracer did not see opened"),
        "{text}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_linkat_without_follow_keeps_external_symlink_safe() {
    let Some(shell) = shell() else { return };
    let (fixture, args) = macos_reconciliation_fixture("linkat-nofollow");
    let argv = [shell.to_str().unwrap(), args[0].as_str(), args[1].as_str()];
    let text = success(&fixture.run(&argv, &[]));
    assert!(
        text.contains("SYSCALL_OK=linkat-nofollow")
            && text.contains("EXERCISED=linkat-nofollow")
            && text.contains("stoop: recorded"),
        "{text}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_linkat_following_stream_is_not_recorded() {
    macos_refuses_scratch_case("linkat-follow");
}

#[cfg(unix)]
#[test]
#[ignore = "removed in Z2"]
fn fake_missing_controls_beacon_refuses_recording() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let Some(shell) = shell() else { return };
    let fixture = ShimFixture::new("fake-missing-controls-beacon");
    fixture.write(
        "driver.sh",
        "/usr/bin/env -u STOOP_SHIM_EVENTS -u STOOP_SHIM_RUN /bin/sh \"$1\" env get X\necho CONTROLS_EXECUTED\n",
    );
    let emitter = emitter();
    let argv = [
        shell.to_str().unwrap(),
        "driver.sh",
        emitter.to_str().unwrap(),
    ];
    let text = success(&fixture.run(&argv, &[]));
    assert!(
        text.contains("CONTROLS_EXECUTED")
            && text.contains("not recorded")
            && text
                .contains("runtime hook evidence: the fake hook started without its run controls"),
        "{text}"
    );
    assert!(!fixture.store.join("proofs/shim.json").exists(), "{text}");
}

#[cfg(unix)]
#[test]
#[ignore = "removed in Z2"]
fn fake_start_beacon_precedes_unwritable_events_refusal() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let Some(shell) = shell() else { return };
    let fixture = ShimFixture::new("fake-unwritable-events-beacon");
    fixture.write(
        "driver.sh",
        r#"#!/bin/sh
set -eu
file="$STOOP_SHIM_EVENTS/$$-0123456789abcdef.ndjson"
set -C
: > "$file"
set +C
printf '{"t":"hello","v":2,"run":"%s","rt":"fake","rtv":"1","pid":%s,"ppid":0,"inst":"0123456789abcdef","sync":true,"seq":0}\n' "$STOOP_SHIM_RUN" "$$" >> "$file"
chmod 0500 "$STOOP_SHIM_EVENTS"
trap 'chmod 0700 "$STOOP_SHIM_EVENTS"' EXIT
/bin/sh "$1" env get X
chmod 0700 "$STOOP_SHIM_EVENTS"
trap - EXIT
echo RESTORED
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
        text.contains("RESTORED")
            && text.contains("not recorded")
            && text
                .contains("runtime hook evidence: the fake hook could not start its event stream"),
        "{text}"
    );
    assert!(!fixture.store.join("proofs/shim.json").exists(), "{text}");
}

#[cfg(unix)]
#[test]
fn fake_record_after_bye_refuses_recording() {
    let Some(shell) = shell() else { return };
    let fixture = ShimFixture::new("fake-after-bye");
    fixture.write(
        "driver.sh",
        "/bin/sh \"$1\" env get X\necho AFTER_BYE_EXECUTED\n",
    );
    let emitter = emitter();
    let argv = [
        shell.to_str().unwrap(),
        "driver.sh",
        emitter.to_str().unwrap(),
    ];
    let text = success(&fixture.run(&argv, &[("STOOP_SHIM_FAULT", "fake-after-bye")]));
    assert!(
        text.contains("AFTER_BYE_EXECUTED")
            && text.contains("not recorded")
            && text.contains("continues after bye"),
        "{text}"
    );
    assert!(!fixture.store.join("proofs/shim.json").exists(), "{text}");
}

#[cfg(unix)]
#[test]
#[ignore = "removed in Z2"]
fn fake_selected_without_runtime_records_and_skips() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let Some(shell) = shell() else { return };
    let fixture = ShimFixture::new("fake-no-runtime");
    let argv = [shell.to_str().unwrap(), "-c", "echo NO_RUNTIME_EXECUTED"];
    let first = success(&fixture.run(&argv, &[]));
    assert!(
        first.contains("NO_RUNTIME_EXECUTED") && first.contains("stoop: recorded"),
        "{first}"
    );
    let second = success(&fixture.run(&argv, &[]));
    assert!(
        second.contains("stoop: skip") && !second.contains("NO_RUNTIME_EXECUTED"),
        "{second}"
    );
}

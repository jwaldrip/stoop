#![cfg(unix)]
//! The server's lifetime and its argument contract. A run never outlives the server: end of
//! input, SIGTERM, SIGINT, SIGHUP and SIGKILL all stop the command. A cancelled request that is
//! still queued is never answered. Argument mistakes follow the protocol's error rules, and
//! error text is escaped exactly once.

mod common;
mod support;

use common::*;
use serde_json::{json, Value};
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

// Resolve the host PID by the unique shell argv, not a PID printed inside a namespace.
fn host_pid(marker: &str) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let output = std::process::Command::new("ps")
            .args(["-A", "-o", "pid=", "-o", "comm=", "-o", "command="])
            .output()
            .expect("ps runs");
        assert!(output.status.success());
        let suffix = format!(" {marker}");
        let matches: Vec<u32> = String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter(|line| line.ends_with(&suffix))
            .filter_map(|line| {
                let mut columns = line.split_whitespace();
                let pid = columns.next()?.parse().ok()?;
                let executable = columns.next()?;
                (executable.rsplit('/').next() == Some("sh")).then_some(pid)
            })
            .collect();
        if let [pid] = matches.as_slice() {
            return *pid;
        }
        assert!(
            Instant::now() < deadline,
            "cannot identify process {marker}: {matches:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[derive(Clone, Copy)]
struct HostTree {
    shell: u32,
    sleeper: u32,
}

fn host_tree(marker: &str) -> HostTree {
    let shell = host_pid(marker);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let output = std::process::Command::new("ps")
            .args(["-A", "-o", "pid=", "-o", "ppid=", "-o", "comm="])
            .output()
            .expect("ps runs");
        assert!(output.status.success());
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let mut fields = line.split_whitespace();
            let Some(pid) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            let Some(parent) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            let Some(command) = fields.next() else {
                continue;
            };
            if parent == shell && command.rsplit('/').next() == Some("sleep") {
                return HostTree {
                    shell,
                    sleeper: pid,
                };
            }
        }
        assert!(
            Instant::now() < deadline,
            "sleep child of {shell} did not start"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn wait_tree_gone(tree: HostTree, within: Duration) -> bool {
    let deadline = Instant::now() + within;
    loop {
        if process_gone(tree.shell) && process_gone(tree.sleeper) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn start_sleeping_run(m: &mut Mcp, id: i64, pidfile: &Path) -> HostTree {
    let marker = format!(
        "stoop-mcp-{}-{id}-{}",
        std::process::id(),
        pidfile
            .parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
    );
    let script = format!(
        "echo started > {}; exec sh -c 'while :; do sleep 60; done' {marker}",
        pidfile.display()
    );
    m.send(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": modern(tool_call(
            "run",
            json!({"argv": ["sh", "-c", script], "timeout_s": 120}),
        )),
    }));
    wait_for_file(pidfile, Duration::from_secs(20)).expect("the command started");
    host_tree(&marker)
}

#[test]
fn stdin_ending_mid_call_cancels_it_and_leaves_nothing_running() {
    let dir = temp_dir("life-eof");
    let pidfile = dir.join("pid.txt");
    let mut m = Mcp::spawn(&["--allow-run"], &dir);
    let pid = start_sleeping_run(&mut m, 1, &pidfile);
    let started = Instant::now();
    let (code, lines) = m.finish();
    assert_eq!(code, Some(0), "stdin ended: the server exits 0");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the exit took {:?}",
        started.elapsed()
    );
    assert!(
        wait_tree_gone(pid, Duration::from_secs(5)),
        "the command outlived the server"
    );
    let answered = assert_protocol_only(&lines)
        .iter()
        .any(|message| message["id"] == json!(1));
    assert!(!answered, "a cancelled call was answered: {lines:?}");
}

#[test]
fn sigterm_stops_the_command_and_exits() {
    let dir = temp_dir("life-term");
    let pidfile = dir.join("pid.txt");
    let mut m = Mcp::spawn(&["--allow-run"], &dir);
    let pid = start_sleeping_run(&mut m, 1, &pidfile);
    signal(m.pid(), libc::SIGTERM);
    let (code, _) = m.finish();
    assert_eq!(
        code,
        Some(128 + libc::SIGTERM),
        "the server exits with the signal status"
    );
    assert!(
        wait_tree_gone(pid, Duration::from_secs(5)),
        "SIGTERM left the command running"
    );
}

#[test]
fn sighup_stops_the_command_and_exits() {
    let dir = temp_dir("life-hup");
    let pidfile = dir.join("pid.txt");
    let mut m = Mcp::spawn(&["--allow-run"], &dir);
    let pid = start_sleeping_run(&mut m, 1, &pidfile);
    signal(m.pid(), libc::SIGHUP);
    let (code, _) = m.finish();
    assert_eq!(code, Some(128 + libc::SIGHUP));
    assert!(
        wait_tree_gone(pid, Duration::from_secs(5)),
        "SIGHUP left the command running"
    );
}

#[test]
fn sigkill_of_the_server_still_stops_the_command() {
    // SIGKILL cannot be caught. The watchdog sees the heartbeat close and kills the group.
    let dir = temp_dir("life-kill");
    let pidfile = dir.join("pid.txt");
    let mut m = Mcp::spawn(&["--allow-run"], &dir);
    let pid = start_sleeping_run(&mut m, 1, &pidfile);
    signal(m.pid(), libc::SIGKILL);
    let (code, _) = m.finish();
    assert_eq!(code, None, "the server was killed by a signal");
    assert!(
        wait_tree_gone(pid, Duration::from_secs(10)),
        "SIGKILL of the server left the command running"
    );
}

#[test]
fn cancelling_a_run_kills_the_commands_whole_process_group() {
    let dir = temp_dir("life-group");
    let childfile = dir.join("child.txt");
    let mut m = Mcp::spawn(&["--allow-run"], &dir);
    // The uniquely named background shell allows the host to find it across PID namespaces.
    let marker = format!("stoop-mcp-group-{}", std::process::id());
    let script = format!(
        "sh -c 'echo started > {}; while :; do sleep 60; done' {marker} & wait",
        childfile.display()
    );
    m.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": modern(tool_call(
            "run",
            json!({"argv": ["sh", "-c", script], "timeout_s": 120}),
        )),
    }));
    wait_for_file(&childfile, Duration::from_secs(20)).expect("the background process started");
    let child = host_tree(&marker);
    m.notify(
        "notifications/cancelled",
        json!({"requestId": 1, "reason": "test"}),
    );
    assert!(
        wait_tree_gone(child, Duration::from_secs(5)),
        "the background process survived the cancellation"
    );
    let (code, _) = m.finish();
    assert_eq!(code, Some(0));
}

#[test]
fn a_queued_request_cancelled_before_its_turn_is_never_answered() {
    let dir = temp_dir("life-queued");
    let pidfile = dir.join("pid.txt");
    let mut m = Mcp::spawn(&["--allow-run"], &dir);
    let pid = start_sleeping_run(&mut m, 1, &pidfile);
    // Queued behind the run, then cancelled before its turn.
    m.send(
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": modern(json!({}))}),
    );
    std::thread::sleep(Duration::from_millis(200));
    m.notify(
        "notifications/cancelled",
        json!({"requestId": 2, "reason": "test"}),
    );
    m.notify(
        "notifications/cancelled",
        json!({"requestId": 1, "reason": "test"}),
    );
    let pong = m.call(json!(3), "ping", json!({}));
    assert_eq!(pong["id"], json!(3), "{pong}");
    let (code, lines) = m.finish();
    assert_eq!(code, Some(0));
    let messages = assert_protocol_only(&lines);
    assert!(
        !messages.iter().any(|message| message["id"] == json!(2)),
        "the cancelled queued request was answered: {lines:?}"
    );
    assert!(wait_tree_gone(pid, Duration::from_secs(5)));
}

#[test]
fn stdin_closing_mid_call_answers_nothing_queued() {
    // A request queued behind a run is dropped when stdin ends. After the run is cancelled,
    // nothing is answered.
    let dir = temp_dir("life-eof-queued");
    let pidfile = dir.join("pid.txt");
    let mut m = Mcp::spawn(&["--allow-run"], &dir);
    let pid = start_sleeping_run(&mut m, 1, &pidfile);
    m.send(
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": modern(json!({}))}),
    );
    let (code, lines) = m.finish();
    assert_eq!(code, Some(0), "stdin ended: the server exits 0");
    assert!(
        wait_tree_gone(pid, Duration::from_secs(5)),
        "the command outlived the server"
    );
    let messages = assert_protocol_only(&lines);
    let answered: Vec<&Value> = messages
        .iter()
        .filter(|message| message.get("id").is_some())
        .collect();
    assert!(
        answered.is_empty(),
        "a request was answered after stdin ended: {lines:?}"
    );
}

#[test]
fn a_command_cannot_read_the_protocol_stream() {
    // The command reads stdin. It gets an empty stream, so the next protocol message is still
    // answered, and the output carries only what the command printed.
    let dir = temp_dir("life-stdin");
    let mut m = Mcp::spawn(&["--allow-run"], &dir);
    let r = m.call(
        json!(1),
        "tools/call",
        modern(tool_call(
            "run",
            json!({"argv": ["sh", "-c", "cat; echo done"], "timeout_s": 30}),
        )),
    );
    assert_eq!(
        result(&r)["structuredContent"]["stdout"]["text"],
        "done\n",
        "{r}"
    );
    let pong = m.call(json!(2), "ping", json!({}));
    assert_eq!(pong["id"], json!(2), "{pong}");
    m.finish();
}

#[test]
fn outside_a_repository_without_root_the_server_refuses_to_start() {
    let dir = temp_dir("life-no-git");
    let mut cmd = support::stoop();
    cmd.arg("mcp").current_dir(&dir).stdin(Stdio::null());
    clear_env(&mut cmd);
    let out = cmd.output().expect("stoop runs");
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--root"), "{err}");
    assert!(out.stdout.is_empty(), "a refused start wrote to stdout");
}

#[test]
fn a_non_object_params_value_is_invalid_params_with_the_request_id() {
    let dir = temp_dir("life-params");
    let mut m = Mcp::spawn(&[], &dir);
    m.send(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": "hello"}));
    let r = m.next_message(Duration::from_secs(10)).expect("an error");
    assert_eq!(error_code(&r), -32602, "{r}");
    assert_eq!(r["id"], json!(1));
    m.finish();
}

#[test]
fn an_unknown_argument_name_is_invalid_params() {
    let dir = temp_dir("life-unknown-arg");
    let mut m = Mcp::spawn(&[], &dir);
    let r = m.call(
        json!(1),
        "tools/call",
        modern(tool_call("guide", json!({"topik": "run"}))),
    );
    assert_eq!(error_code(&r), -32602, "{r}");
    assert!(
        r["error"]["message"].as_str().unwrap().contains("topik"),
        "{r}"
    );
    m.finish();
}

#[test]
fn a_tool_error_is_escaped_once() {
    // The topic holds a literal "%0A" and a workflow-command separator. The text shows each
    // escaped once: "%250A" for the literal percent sequence, never "%25250A".
    let dir = temp_dir("life-escape-once");
    let mut m = Mcp::spawn(&[], &dir);
    let r = m.call(
        json!(1),
        "tools/call",
        modern(tool_call("guide", json!({"topic": "x::error::y%0A"}))),
    );
    let res = result(&r);
    assert_eq!(res["isError"], true, "{r}");
    let text = text_of(res);
    assert!(
        text.contains("named x%3A%3Aerror%3A%3Ay%250A;"),
        "the topic was not escaped exactly once: {text}"
    );
    assert!(
        !text.contains("%25250A"),
        "the text was escaped twice: {text}"
    );
    m.finish();
}

#[test]
fn a_bidirectional_character_in_an_error_is_escaped() {
    let dir = temp_dir("life-bidi");
    let mut m = Mcp::spawn(&[], &dir);
    let r = m.call(
        json!(1),
        "tools/call",
        modern(tool_call("guide", json!({"topic": "\u{202e}reversed"}))),
    );
    let text = text_of(result(&r));
    assert!(
        !text.contains('\u{202e}'),
        "a raw bidi character reached the text: {text}"
    );
    assert!(text.contains("\\u{202e}"), "{text}");
    m.finish();
}

#[cfg(target_os = "linux")]
#[test]
fn a_root_that_is_not_utf8_is_refused_at_start() {
    use std::os::unix::ffi::OsStrExt;
    // APFS refuses a directory name that is not UTF-8, so this runs on Linux only.
    let base = temp_dir("life-utf8-root");
    let root = base.join(std::ffi::OsStr::from_bytes(b"root-\xff"));
    std::fs::create_dir(&root).expect("a directory whose name is not UTF-8");
    let mut cmd = support::stoop();
    cmd.args(["mcp", "--root"]).arg(&root).stdin(Stdio::null());
    clear_env(&mut cmd);
    let out = cmd.output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("not valid UTF-8"), "{err}");
}

#[cfg(target_os = "linux")]
#[test]
fn a_git_root_whose_path_is_not_utf8_is_refused_at_start() {
    use std::os::unix::ffi::OsStrExt;
    let base = temp_dir("life-utf8-git");
    let project = base.join(std::ffi::OsStr::from_bytes(b"repo-\xff"));
    std::fs::create_dir_all(project.join("sub")).expect("a directory whose name is not UTF-8");
    git(&project, &["init", "-q"]);
    let mut cmd = support::stoop();
    cmd.arg("mcp")
        .current_dir(project.join("sub"))
        .stdin(Stdio::null());
    clear_env(&mut cmd);
    let out = cmd.output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("not valid UTF-8"), "{err}");
}

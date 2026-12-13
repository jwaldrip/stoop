//! Replace only the provider's artifact storage with a directory. Both peer
//! commands, their stores, the wire protocol, pack, merge and replay are real.
use super::{copy_tree, send, Dir};
use crate::support::{self, ClearStoopEnv};
use serde_json::Value;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

struct Job {
    root: PathBuf,
    socket: PathBuf,
    server: Option<thread::JoinHandle<()>>,
}

fn transfer(root: &Path, payload: &Path, req: &Value) -> bool {
    let mut cli = support::stoop();
    cli.clear_stoop_env()
        .current_dir(root)
        .env("PATH", "/usr/bin:/bin");
    match req["op"].as_str().unwrap() {
        "pass-publish" if !payload.exists() => {
            let out = cli
                .args([
                    "store",
                    "pack",
                    "--store",
                    ".stoop",
                    "--outputs-store",
                    ".stoop/outputs",
                    "--key",
                    req["key"].as_str().unwrap(),
                    "--proof",
                    req["proof"].as_str().unwrap(),
                    "--into",
                ])
                .arg(payload.with_extension("staging"))
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            assert!(
                String::from_utf8_lossy(&out.stdout).contains("packed 1 proofs"),
                "{out:?}"
            );
            fs::rename(payload.with_extension("staging"), payload).unwrap();
            true
        }
        "pass-publish" => false,
        "pass-find" => {
            let key = req["key"].as_str().unwrap();
            if !payload.join("proofs").join(format!("{key}.json")).is_file() {
                return false;
            }
            let out = cli
                .args(["store", "merge", "--store", ".stoop", "--from"])
                .arg(payload)
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            true
        }
        "fetch" => {
            let bundle = payload
                .join("bundles")
                .join(req["content"].as_str().unwrap());
            if !bundle.is_dir() {
                return false;
            }
            let into = Path::new(req["into"].as_str().unwrap());
            assert!(into.starts_with(root.parent().unwrap()));
            copy_tree(&bundle, into);
            true
        }
        op => panic!("unexpected relay request: {op}"),
    }
}

impl Job {
    fn new(base: &Path, id: &str, input: &str) -> Self {
        let dir = base.join(id);
        let root = dir.join("checkout");
        let socket = dir.join("relay.sock");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir(dir.join("incoming")).unwrap();
        fs::write(root.join("input"), input).unwrap();
        let payload = base.join("published");
        let listener = UnixListener::bind(&socket).unwrap();
        let checkout = root.clone();
        let server = thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut len = [0u8; 4];
                if stream.read_exact(&mut len).is_err() {
                    break;
                }
                let mut body = vec![0; u32::from_be_bytes(len) as usize];
                stream.read_exact(&mut body).unwrap();
                let request: Value = serde_json::from_slice(&body).unwrap();
                if transfer(&checkout, &payload, &request) {
                    send(&mut stream, br#"{"status":"hit"}"#);
                } else {
                    send(&mut stream, br#"{"status":"miss"}"#);
                }
            }
        });
        Self {
            root,
            socket,
            server: Some(server),
        }
    }

    fn command(&self, script: &str) -> Command {
        let dir = self.root.parent().unwrap();
        let name = dir.file_name().unwrap().to_str().unwrap();
        let script_path = dir.join(format!("{name}.sh"));
        fs::write(&script_path, script).unwrap();
        let mut command = support::stoop();
        command
            .clear_stoop_env()
            .current_dir(&self.root)
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", "/tmp")
            .env("STOOP_PEER_RELAY", "1")
            .env("STOOP_OUTPUTS_RELAY", &self.socket)
            .env("STOOP_LEARN_VOLATILE", "0")
            .env("STOOP_REPORT", "off")
            .env("GITHUB_JOB", name)
            .env("GITHUB_WORKFLOW", name)
            .env("GITHUB_REF", format!("refs/heads/{name}"))
            .args(["sh", "--root", ".", "--restore", "out"])
            .arg(script_path);
        command
    }

    fn start(&self, script: &str) -> Child {
        self.command(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        drop(UnixStream::connect(&self.socket));
        if let Some(worker) = self.server.take() {
            if worker.join().is_err() && !thread::panicking() {
                panic!("relay failed");
            }
        }
    }
}

const COPY: &str =
    "mkdir out; cat input > out/data; printf 'winner stdout\\n'; printf 'winner stderr\\n' >&2\n";

fn assert_result(job: &Job, out: &Output, expected: &str, data: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stderr.contains(expected),
        "{stderr}"
    );
    assert_eq!(out.stdout, b"winner stdout\n");
    assert_eq!(stderr.matches("winner stderr").count(), 1, "{stderr}");
    assert_eq!(fs::read_to_string(job.root.join("out/data")).unwrap(), data);
}

#[test]
fn a_short_pass_crosses_branches_but_a_different_read_or_missing_log_runs() {
    let tmp = Dir::new("branches");
    let first = Job::new(&tmp.0, "pr", "one");
    assert_result(
        &first,
        &first.command(COPY).output().unwrap(),
        "stoop: recorded",
        "one",
    );
    let same = Job::new(&tmp.0, "queue", "one");
    let hit = same.command(COPY).output().unwrap();
    assert_result(&same, &hit, "stoop: skip", "one");
    assert!(String::from_utf8_lossy(&hit.stderr).contains("replaying"));
    let changed = Job::new(&tmp.0, "different", "two");
    assert_result(
        &changed,
        &changed.command(COPY).output().unwrap(),
        "input input changed",
        "two",
    );
    let forced = Job::new(&tmp.0, "nightly", "one");
    let rerun = forced
        .command(COPY)
        .env("STOOP_FULL", "1")
        .output()
        .unwrap();
    assert_result(&forced, &rerun, "STOOP_FULL is set", "one");
    // Remove only the log bundle, leaving the named output bundle available.
    let proof = fs::read_dir(tmp.0.join("published/proofs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let doc: Value = serde_json::from_slice(&fs::read(proof.path()).unwrap()).unwrap();
    let outputs = doc["proofs"][0]["restore"]["content"]
        .as_str()
        .unwrap()
        .trim_start_matches("o-");
    let mut removed = 0;
    for entry in fs::read_dir(tmp.0.join("published/bundles")).unwrap() {
        let entry = entry.unwrap();
        if entry.file_name() != outputs {
            fs::remove_dir_all(entry.path()).unwrap();
            removed += 1;
        }
    }
    assert_eq!(removed, 1);
    let missing = Job::new(&tmp.0, "missing", "one");
    assert_result(
        &missing,
        &missing.command(COPY).output().unwrap(),
        "the log is not in the cache",
        "one",
    );
}

#[test]
fn an_identical_loser_exits_early_and_replays_only_the_winner() {
    let tmp = Dir::new("race");
    let first = Job::new(&tmp.0, "first", "one");
    let second = Job::new(&tmp.0, "second", "one");
    // The start marker is outside the observed checkout, and the pipe is a
    // barrier. The loser cannot possibly finish normally while we hold its stdin.
    let marker = tmp.0.join("started");
    let script = format!(
        "cat input >/dev/null; printf x >> '{}'; read -r -t 25 gate || exit 73; {COPY}",
        marker.display()
    );
    let mut loser = second.start(&script);
    let hold = loser.stdin.take().unwrap();
    let end = Instant::now() + Duration::from_secs(15);
    while !marker.exists() {
        assert!(
            Instant::now() < end && loser.try_wait().unwrap().is_none(),
            "loser failed to reach barrier"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let mut winner = first.start(&script);
    winner.stdin.take().unwrap().write_all(b"go\n").unwrap();
    let recorded = winner.wait_with_output().unwrap();
    assert_result(&first, &recorded, "stoop: recorded", "one");
    let out = loser.wait_with_output().unwrap();
    drop(hold);
    assert_result(&second, &out, "stoop: exited early", "one");
    assert_eq!(fs::read(marker).unwrap(), b"xx");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("stoop: recorded"), "{stderr}");
}

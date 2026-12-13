//! A bundle fetched through the outputs relay is verified before it is restored, and every way the
//! relay can fail runs the command: never a skip, never a failed job.
#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

#[path = "support/peer.rs"]
mod peer;
mod support;

use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

static NEXT: AtomicUsize = AtomicUsize::new(0);

/// The first run creates `out`; a later run only counts itself, and fails when `counter/fail` exists.
const SCRIPT: &str = "mkdir -p counter; if test -e counter/runs; then printf x >> counter/runs; if test -e counter/fail; then exit 7; fi; exit 0; fi; printf x > counter/runs; mkdir -p out/s; printf hi > out/a; printf x > out/s/b; chmod +x out/s/b; ln -s a out/l";

struct Dir(PathBuf);
impl Dir {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "stoop-relay-e2e-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        Self(root)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn digest_path(root: &Path, kind: &str, bytes: &[u8]) -> PathBuf {
    let hash = blake3::hash(bytes).to_hex().to_string();
    root.join(kind).join(&hash[..2]).join(&hash[2..])
}

type Damage = Box<dyn Fn(&Path) + Send>;

enum Reply {
    /// Fill `into` from a copy of a recorded outputs store, optionally damaging it first.
    Bundle {
        source: PathBuf,
        delay: Duration,
        damage: Option<Damage>,
    },
    Miss,
    Error(&'static str, &'static str),
    Raw(Vec<u8>),
    Drop,
    Hang(Duration),
}

struct Relay {
    socket: PathBuf,
    requests: Arc<Mutex<Vec<Value>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

fn send(stream: &mut UnixStream, body: &[u8]) {
    let _ = stream.write_all(&(body.len() as u32).to_be_bytes());
    let _ = stream.write_all(body);
}

impl Relay {
    fn start(dir: &Path, reply: Reply) -> Self {
        fs::create_dir_all(dir).unwrap();
        let socket = dir.join("relay.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&requests);
        let done = Arc::clone(&stop);
        let thread = std::thread::spawn(move || loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut prefix = [0u8; 4];
                    if stream.read_exact(&mut prefix).is_err() {
                        continue;
                    }
                    let mut body = vec![0u8; u32::from_be_bytes(prefix) as usize];
                    if stream.read_exact(&mut body).is_err() {
                        continue;
                    }
                    let request: Value = serde_json::from_slice(&body).unwrap();
                    seen.lock().unwrap().push(request.clone());
                    match &reply {
                        Reply::Bundle {
                            source,
                            delay,
                            damage,
                        } => {
                            std::thread::sleep(*delay);
                            let into = PathBuf::from(request["into"].as_str().unwrap());
                            fs::DirBuilder::new().mode(0o700).create(&into).unwrap();
                            copy_tree(&source.join("objects"), &into.join("objects"));
                            copy_tree(&source.join("manifests"), &into.join("manifests"));
                            if let Some(damage) = damage {
                                damage(&into);
                            }
                            send(&mut stream, br#"{"status":"hit"}"#);
                        }
                        Reply::Miss => send(&mut stream, br#"{"status":"miss"}"#),
                        Reply::Error(kind, message) => send(
                            &mut stream,
                            json!({"status": "error", "kind": kind, "message": message})
                                .to_string()
                                .as_bytes(),
                        ),
                        Reply::Raw(bytes) => {
                            let _ = stream.write_all(bytes);
                        }
                        Reply::Drop => {}
                        Reply::Hang(time) => std::thread::sleep(*time),
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if done.load(Ordering::SeqCst) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        });
        Self {
            socket,
            requests,
            stop,
            thread: Some(thread),
        }
    }
    fn requests(&self) -> Vec<Value> {
        self.requests.lock().unwrap().clone()
    }
}
impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A recorded run whose outputs store and outputs are then gone, as on a fresh runner.
struct Fixture {
    work: Dir,
    /// The recorded outputs store, what a cache entry would hold.
    bucket: Dir,
    relay_dir: Dir,
}

impl Fixture {
    fn new() -> Self {
        let work = Dir::new("work");
        let bucket = Dir::new("bucket");
        let relay_dir = Dir::new("relay");
        fs::write(work.0.join(".stoopignore"), "counter\n").unwrap();
        let first = invoke(&work.0, &[], &[]);
        passed(&first);
        assert!(
            stderr(&first).contains("stored 5 outputs (3 bytes)"),
            "{}",
            stderr(&first)
        );
        assert_eq!(fs::read(work.0.join("counter/runs")).unwrap(), b"x");
        copy_tree(&work.0.join(".stoop/outputs/v1"), &bucket.0);
        fs::remove_dir_all(work.0.join("out")).unwrap();
        Self {
            work,
            bucket,
            relay_dir,
        }
    }
    /// A fresh runner: the outputs store is gone as well, so only the relay can supply the bytes.
    fn fresh() -> Self {
        let fixture = Self::new();
        fs::remove_dir_all(fixture.work.0.join(".stoop/outputs")).unwrap();
        fixture
    }
    fn relay(&self, reply: Reply) -> Relay {
        Relay::start(&self.relay_dir.0, reply)
    }
    fn damaged(&self, damage: Option<Damage>) -> Reply {
        Reply::Bundle {
            source: self.bucket.0.clone(),
            delay: Duration::ZERO,
            damage,
        }
    }
    fn run(&self, relay: &Relay, env: &[(&str, &str)]) -> Output {
        let mut all = vec![("STOOP_OUTPUTS_RELAY", relay.socket.to_str().unwrap())];
        all.extend_from_slice(env);
        invoke(&self.work.0, &[], &all)
    }
    fn counter(&self) -> Vec<u8> {
        fs::read(self.work.0.join("counter/runs")).unwrap()
    }
    fn local_objects(&self) -> PathBuf {
        self.work.0.join(".stoop/outputs/v1/objects")
    }
    fn incoming_is_empty(&self) -> bool {
        fs::read_dir(self.relay_dir.0.join("incoming"))
            .map_or(true, |mut entries| entries.next().is_none())
    }
    /// The command ran again (it only counts itself), and the tree holds nothing the relay sent.
    fn assert_ran(&self, output: &Output, reason: &str) {
        let text = stderr(output);
        assert!(text.contains("stoop: run capture"), "{text}");
        assert!(text.contains(reason), "{text}");
        assert!(!text.contains("stoop: skip capture"), "{text}");
        assert_eq!(self.counter(), b"xx", "{text}");
        assert!(!self.work.0.join("out").exists(), "{text}");
        assert!(self.incoming_is_empty());
    }
}

fn invoke(work: &Path, opts: &[&str], env: &[(&str, &str)]) -> Output {
    invoke_keyed(work, "capture", opts, env)
}

fn invoke_keyed(work: &Path, key: &str, opts: &[&str], env: &[(&str, &str)]) -> Output {
    invoke_script(work, key, SCRIPT, opts, env)
}

fn invoke_script(
    work: &Path,
    key: &str,
    script: &str,
    opts: &[&str],
    env: &[(&str, &str)],
) -> Output {
    let mut command = support::stoop();
    command.env_remove("GITHUB_ACTIONS");
    command
        .current_dir(work)
        .args([
            "run",
            "--key",
            key,
            "--ignore-env",
            "STOOP_FULL",
            "--ignore-env",
            "STOOP_SHADOW",
        ])
        .args(["--restore", "out"])
        .args(opts)
        .args(["--", "sh", "-c", script])
        .env_remove("STOOP_RESTORE")
        .env_remove("STOOP_OUTPUTS_STORE")
        .env_remove("STOOP_OUTPUTS_RELAY")
        .env_remove("STOOP_STORE")
        .env_remove("STOOP_FULL")
        .env_remove("STOOP_OFF")
        .env("STOOP_LEARN_VOLATILE", "0");
    for (name, value) in env {
        command.env(name, value);
    }
    command.output().unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}
fn passed(output: &Output) {
    assert!(output.status.success(), "{}", stderr(output));
}

/// A stoop command other than `run`, in the recorded work directory.
fn cli(work: &Path, args: &[&str]) -> Output {
    let mut command = support::stoop();
    command
        .env_remove("GITHUB_ACTIONS")
        .env_remove("STOOP_STORE")
        .env_remove("STOOP_OUTPUTS_STORE")
        .env_remove("STOOP_OUTPUTS_RELAY")
        .current_dir(work)
        .args(args);
    command.output().unwrap()
}

#[test]
fn a_bundle_is_verified_installed_and_then_the_run_is_skipped() {
    let fixture = Fixture::fresh();
    let relay = fixture.relay(Reply::Bundle {
        source: fixture.bucket.0.clone(),
        delay: Duration::from_millis(400),
        damage: None,
    });
    let output = fixture.run(&relay, &[]);
    passed(&output);
    let text = stderr(&output);
    assert!(text.contains("stoop: skip capture:"), "{text}");
    assert!(text.contains("restored 5 outputs (3 bytes)"), "{text}");
    // The skip is reported only after the fetch finished and the bytes were installed.
    let line = text
        .lines()
        .find(|line| line.starts_with("stoop: skip capture:"))
        .unwrap();
    let took: u64 = line
        .split("ms)")
        .next()
        .and_then(|head| head.rsplit('(').next())
        .and_then(|number| number.parse().ok())
        .unwrap_or_else(|| panic!("no timing in {text}"));
    assert!(took >= 400, "skipped after {took} ms: {text}");
    assert_eq!(fixture.counter(), b"x", "the command must not run");
    let out = fixture.work.0.join("out");
    assert_eq!(fs::read(out.join("a")).unwrap(), b"hi");
    assert_eq!(fs::read(out.join("s/b")).unwrap(), b"x");
    assert_ne!(
        fs::metadata(out.join("s/b")).unwrap().permissions().mode() & 0o111,
        0
    );
    assert_eq!(fs::read_link(out.join("l")).unwrap(), Path::new("a"));
    let requests = relay.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert_eq!(requests[0]["op"], "fetch");
    let proof: Value = serde_json::from_slice(
        &fs::read(fixture.work.0.join(".stoop/proofs/capture.json")).unwrap(),
    )
    .unwrap();
    let content = proof["proofs"][0]["restore"]["content"].as_str().unwrap();
    assert_eq!(requests[0]["content"], content.strip_prefix("o-").unwrap());
    assert!(requests[0].get("manifest").is_none(), "{requests:?}");
    assert!(fixture.incoming_is_empty());
    // Fetched once: the bundle is in the local store now, so the relay is not asked again.
    fs::remove_dir_all(&out).unwrap();
    let again = fixture.run(&relay, &[]);
    passed(&again);
    assert!(
        stderr(&again).contains("stoop: skip capture:"),
        "{}",
        stderr(&again)
    );
    assert_eq!(relay.requests().len(), 1);
}

#[test]
fn an_intact_local_store_never_asks_the_relay() {
    let fixture = Fixture::new();
    let relay = fixture.relay(Reply::Error("unavailable", "must not be asked"));
    let output = fixture.run(&relay, &[]);
    passed(&output);
    assert!(
        stderr(&output).contains("stoop: skip capture:"),
        "{}",
        stderr(&output)
    );
    assert!(relay.requests().is_empty());
}

#[test]
fn evicted_or_never_stored_outputs_run_the_command_and_say_so() {
    let fixture = Fixture::fresh();
    let relay = fixture.relay(Reply::Miss);
    let output = fixture.run(&relay, &[]);
    passed(&output);
    fixture.assert_ran(&output, "the outputs are not in the cache");
    assert_eq!(relay.requests().len(), 1);
}

#[test]
fn a_failing_relay_runs_the_command_and_is_reported_apart_from_a_miss() {
    for (kind, message) in [
        (
            "forbidden",
            "cache read denied: token has no readable scopes",
        ),
        ("unavailable", "HTTP 503"),
        ("timeout", "download timed out"),
    ] {
        let fixture = Fixture::fresh();
        let relay = fixture.relay(Reply::Error(kind, message));
        let output = fixture.run(&relay, &[]);
        passed(&output);
        fixture.assert_ran(
            &output,
            &format!("the outputs relay failed: {kind}: {message}"),
        );
        assert!(
            !stderr(&output).contains("not in the cache"),
            "{}",
            stderr(&output)
        );
    }
}

#[test]
fn a_relay_that_is_gone_garbled_or_silent_runs_the_command() {
    let cases: [(&str, Reply); 3] = [
        ("garbled", Reply::Raw(b"\0\0\0\x05hello".to_vec())),
        ("dropped", Reply::Drop),
        (
            "hit-ish",
            Reply::Raw(b"\0\0\0\x10{\"status\":\"ok\"}  ".to_vec()),
        ),
    ];
    for (name, reply) in cases {
        let fixture = Fixture::fresh();
        let relay = fixture.relay(reply);
        let output = fixture.run(&relay, &[]);
        passed(&output);
        fixture.assert_ran(&output, "the outputs relay failed");
        let _ = name;
    }
    let fixture = Fixture::fresh();
    let missing = fixture.relay_dir.0.join("nowhere.sock");
    let output = invoke(
        &fixture.work.0,
        &[],
        &[("STOOP_OUTPUTS_RELAY", missing.to_str().unwrap())],
    );
    passed(&output);
    fixture.assert_ran(&output, "cannot reach the outputs relay");
}

#[test]
fn a_relay_slower_than_the_lookup_deadline_runs_the_command_without_a_proof() {
    let fixture = Fixture::fresh();
    let relay = fixture.relay(Reply::Hang(Duration::from_secs(4)));
    let started = std::time::Instant::now();
    let output = fixture.run(&relay, &[("STOOP_LOOKUP_TIMEOUT", "1s")]);
    passed(&output);
    let text = stderr(&output);
    assert!(
        text.contains("passed STOOP_LOOKUP_TIMEOUT (1s); running it plainly"),
        "{text}"
    );
    assert!(started.elapsed() < Duration::from_secs(4), "{text}");
    assert_eq!(fixture.counter(), b"xx");
    assert!(!fixture.work.0.join("out").exists());
}

#[test]
fn the_exit_status_is_the_commands_when_the_relay_fails() {
    let fixture = Fixture::fresh();
    fs::write(fixture.work.0.join("counter/fail"), "").unwrap();
    let relay = fixture.relay(Reply::Error("unavailable", "HTTP 500"));
    let output = fixture.run(&relay, &[]);
    assert_eq!(output.status.code(), Some(7), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("the outputs relay failed"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_corrupt_object_is_refused_and_its_bytes_never_reach_the_store_or_the_tree() {
    let fixture = Fixture::fresh();
    let relay = fixture.relay(fixture.damaged(Some(Box::new(|into| {
        let object = digest_path(into, "objects", b"hi");
        fs::write(object, b"HI").unwrap();
    }))));
    let output = fixture.run(&relay, &[]);
    passed(&output);
    fixture.assert_ran(&output, "does not match its digest");
    assert!(!digest_path(&fixture.work.0.join(".stoop/outputs/v1"), "objects", b"hi").exists());
    assert!(!digest_path(&fixture.work.0.join(".stoop/outputs/v1"), "objects", b"HI").exists());
    assert!(fixture.local_objects().exists());
}

#[test]
fn a_partial_bundle_runs_the_command() {
    let fixture = Fixture::fresh();
    let relay = fixture.relay(fixture.damaged(Some(Box::new(|into| {
        fs::remove_file(digest_path(into, "objects", b"hi")).unwrap();
    }))));
    let output = fixture.run(&relay, &[]);
    passed(&output);
    fixture.assert_ran(&output, "the bundle has no object");
}

#[test]
fn a_bundle_without_the_manifest_runs_the_command() {
    let fixture = Fixture::fresh();
    let relay = fixture.relay(fixture.damaged(Some(Box::new(|into| {
        fs::remove_dir_all(into.join("manifests")).unwrap();
    }))));
    let output = fixture.run(&relay, &[]);
    passed(&output);
    fixture.assert_ran(&output, "the bundle has no manifest");
}

#[test]
fn a_link_in_place_of_an_object_is_refused() {
    let fixture = Fixture::fresh();
    let elsewhere = fixture.relay_dir.0.join("hi-copy");
    fs::write(&elsewhere, b"hi").unwrap();
    let relay = fixture.relay(fixture.damaged(Some(Box::new(move |into| {
        let object = digest_path(into, "objects", b"hi");
        fs::remove_file(&object).unwrap();
        symlink(&elsewhere, object).unwrap();
    }))));
    let output = fixture.run(&relay, &[]);
    passed(&output);
    fixture.assert_ran(&output, "is not a regular file");
}

#[test]
fn an_oversized_object_is_refused_before_it_is_read_to_the_end() {
    let fixture = Fixture::fresh();
    let relay = fixture.relay(fixture.damaged(Some(Box::new(|into| {
        // A sparse file: it costs nothing on disk and is larger than the per-file ceiling.
        let object = digest_path(into, "objects", b"hi");
        fs::remove_file(&object).unwrap();
        let file = fs::File::create(object).unwrap();
        file.set_len(1_073_741_825).unwrap();
    }))));
    let output = fixture.run(&relay, &[]);
    passed(&output);
    fixture.assert_ran(&output, "not a regular file within its size limit");
}

#[test]
fn a_bundle_made_by_stoop_outputs_bundle_is_what_a_fresh_runner_restores() {
    let fixture = Fixture::new();
    let proof: Value = serde_json::from_slice(
        &fs::read(fixture.work.0.join(".stoop/proofs/capture.json")).unwrap(),
    )
    .unwrap();
    let content = proof["proofs"][0]["restore"]["content"]
        .as_str()
        .unwrap()
        .strip_prefix("o-")
        .unwrap()
        .to_owned();

    let listed = cli(&fixture.work.0, &["outputs", "list"]);
    passed(&listed);
    let stdout = String::from_utf8_lossy(&listed.stdout).into_owned();
    let fields: Vec<&str> = stdout.trim_end().split('\t').collect();
    assert_eq!(fields.len(), 3, "{stdout}");
    assert_eq!((fields[0], fields[2]), (content.as_str(), "3"), "{stdout}");

    let export = Dir::new("export");
    let bundle = export.0.join("bundle");
    fs::DirBuilder::new().mode(0o700).create(&bundle).unwrap();
    let made = cli(
        &fixture.work.0,
        &[
            "outputs",
            "bundle",
            &content,
            "--into",
            bundle.to_str().unwrap(),
        ],
    );
    passed(&made);

    // A fresh runner has no outputs store: the bundle just made is everything the relay holds.
    fs::remove_dir_all(fixture.work.0.join(".stoop/outputs")).unwrap();
    let relay = fixture.relay(Reply::Bundle {
        source: bundle,
        delay: Duration::ZERO,
        damage: None,
    });
    let output = fixture.run(&relay, &[]);
    passed(&output);
    let text = stderr(&output);
    assert!(text.contains("stoop: skip capture:"), "{text}");
    assert!(text.contains("restored 5 outputs (3 bytes)"), "{text}");
    assert_eq!(fixture.counter(), b"x", "the command must not run: {text}");
    assert_eq!(fs::read(fixture.work.0.join("out/a")).unwrap(), b"hi");

    // The same call refuses a content digest the store does not hold, and leaves no success behind.
    let other = export.0.join("other");
    fs::DirBuilder::new().mode(0o700).create(&other).unwrap();
    let refused = cli(
        &fixture.work.0,
        &[
            "outputs",
            "bundle",
            &"0".repeat(64),
            "--into",
            other.to_str().unwrap(),
        ],
    );
    assert!(!refused.status.success(), "{}", stderr(&refused));
}

#[test]
fn recordings_of_the_same_outputs_are_one_bundle_under_one_content_digest() {
    let fixture = Fixture::new();
    for key in ["second", "third"] {
        // The script records its outputs again only when it has never run in this directory.
        fs::remove_dir_all(fixture.work.0.join("counter")).unwrap();
        let again = invoke_keyed(&fixture.work.0, key, &[], &[]);
        passed(&again);
        assert!(
            stderr(&again).contains("stored 5 outputs (3 bytes)"),
            "{}",
            stderr(&again)
        );
        fs::remove_dir_all(fixture.work.0.join("out")).unwrap();
    }
    let mut contents = Vec::new();
    let mut manifests = Vec::new();
    for key in ["capture", "second", "third"] {
        let proof: Value = serde_json::from_slice(
            &fs::read(fixture.work.0.join(format!(".stoop/proofs/{key}.json"))).unwrap(),
        )
        .unwrap();
        let restore = &proof["proofs"][0]["restore"];
        contents.push(restore["content"].as_str().unwrap().to_owned());
        manifests.push(restore["manifest"].as_str().unwrap().to_owned());
    }
    // Control: three recordings are three manifests, one per proof key.
    manifests.sort();
    manifests.dedup();
    assert_eq!(manifests.len(), 3, "{manifests:?}");
    contents.dedup();
    assert_eq!(contents.len(), 1, "{contents:?}");
    let listed = cli(&fixture.work.0, &["outputs", "list"]);
    passed(&listed);
    let stdout = String::from_utf8_lossy(&listed.stdout).into_owned();
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    assert_eq!(
        stdout.split('\t').next().unwrap(),
        contents[0].strip_prefix("o-").unwrap()
    );
}

#[test]
fn outputs_list_offers_only_what_a_stored_proof_names() {
    let fixture = Fixture::new();
    let listed = cli(&fixture.work.0, &["outputs", "list"]);
    passed(&listed);
    assert_eq!(String::from_utf8_lossy(&listed.stdout).lines().count(), 1);
    // The outputs are still in the store, but nothing points at them any more.
    passed(&cli(&fixture.work.0, &["forget", "capture"]));
    let listed = cli(&fixture.work.0, &["outputs", "list"]);
    passed(&listed);
    assert_eq!(String::from_utf8_lossy(&listed.stdout), "");
}

/// A command that prints on both streams, so the run keeps a log as well as outputs.
const PRINTING: &str = "mkdir -p counter out; printf x >> counter/runs; printf hi > out/a; echo 'tests passed: 3'; echo 'warning: slow test' >&2";

/// A run that kept outputs and a log, then a fresh runner: nothing local, so only the relay can
/// supply either.
struct LoggedFixture {
    work: Dir,
    bucket: Dir,
    relay_dir: Dir,
}

impl LoggedFixture {
    fn fresh() -> Self {
        let work = Dir::new("logged-work");
        let bucket = Dir::new("logged-bucket");
        let relay_dir = Dir::new("logged-relay");
        fs::write(work.0.join(".stoopignore"), "counter\n").unwrap();
        let first = invoke_script(&work.0, "capture", PRINTING, &[], &[]);
        passed(&first);
        let text = stderr(&first);
        assert!(text.contains("stoop: stored the log ("), "{text}");
        copy_tree(&work.0.join(".stoop/outputs/v1"), &bucket.0);
        fs::remove_dir_all(work.0.join("out")).unwrap();
        fs::remove_dir_all(work.0.join(".stoop/outputs")).unwrap();
        Self {
            work,
            bucket,
            relay_dir,
        }
    }

    fn proof(&self) -> Value {
        let file: Value = serde_json::from_slice(
            &fs::read(self.work.0.join(".stoop/proofs/capture.json")).unwrap(),
        )
        .unwrap();
        file["proofs"][0].clone()
    }

    /// The name of the log's cache entry, which is not the name of the outputs' entry.
    fn log_content(&self) -> String {
        let proof = self.proof();
        let object = proof["log"]["object"]
            .as_str()
            .expect("the proof has a log");
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"stoop.outputs.log/1\0");
        hasher.update(object.as_bytes());
        hasher.finalize().to_hex().to_string()
    }

    fn run(&self, relay: &Relay) -> Output {
        invoke_script(
            &self.work.0,
            "capture",
            PRINTING,
            &[],
            &[("STOOP_OUTPUTS_RELAY", relay.socket.to_str().unwrap())],
        )
    }

    fn counter(&self) -> Vec<u8> {
        fs::read(self.work.0.join("counter/runs")).unwrap()
    }
}

#[test]
fn the_relay_supplies_the_log_and_the_skip_replays_it() {
    let fixture = LoggedFixture::fresh();
    let relay = Relay::start(
        &fixture.relay_dir.0,
        Reply::Bundle {
            source: fixture.bucket.0.clone(),
            delay: Duration::ZERO,
            damage: None,
        },
    );
    let output = fixture.run(&relay);
    passed(&output);
    let text = stderr(&output);
    assert!(text.contains("stoop: skip capture:"), "{text}");
    assert_eq!(fixture.counter(), b"x", "the command must not run: {text}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "tests passed: 3\n",
        "{text}"
    );
    let skip = text.find("stoop: skip capture:").unwrap();
    let notice = text.find("stoop: replaying the log recorded").expect(&text);
    let replayed = text.find("warning: slow test").expect(&text);
    assert!(skip < notice && notice < replayed, "{text}");
    // The log is asked for first, under its own name, and the outputs after it.
    let requests = relay.requests();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert_eq!(requests[0]["content"], fixture.log_content());
    let outputs = fixture.proof()["restore"]["content"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(requests[1]["content"], outputs.strip_prefix("o-").unwrap());
    assert_ne!(requests[0]["content"], requests[1]["content"]);
}

#[test]
fn a_cache_without_the_log_runs_the_command_and_says_so() {
    let fixture = LoggedFixture::fresh();
    let relay = Relay::start(&fixture.relay_dir.0, Reply::Miss);
    let output = fixture.run(&relay);
    passed(&output);
    let text = stderr(&output);
    assert!(text.contains("stoop: run capture"), "{text}");
    assert!(text.contains("the log is not in the cache"), "{text}");
    assert!(!text.contains("stoop: skip capture"), "{text}");
    assert!(!text.contains("stoop: replaying"), "{text}");
    assert_eq!(fixture.counter(), b"xx", "{text}");
    // The command ran for real, so its output is on stdout once and recorded again.
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "tests passed: 3\n",
        "{text}"
    );
    assert!(text.contains("stoop: stored the log ("), "{text}");
    assert_eq!(relay.requests().len(), 1, "{:?}", relay.requests());
}

#[test]
fn a_relay_that_fails_for_the_log_runs_the_command() {
    let fixture = LoggedFixture::fresh();
    let relay = Relay::start(
        &fixture.relay_dir.0,
        Reply::Error("unavailable", "HTTP 503"),
    );
    let output = fixture.run(&relay);
    passed(&output);
    let text = stderr(&output);
    assert!(
        text.contains("the outputs relay failed: unavailable: HTTP 503"),
        "{text}"
    );
    assert!(!text.contains("stoop: skip capture"), "{text}");
    assert_eq!(fixture.counter(), b"xx", "{text}");
}

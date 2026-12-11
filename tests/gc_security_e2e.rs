#![cfg(unix)]

mod support;
#[cfg(target_os = "linux")]
use support::ClearStoopEnv;

#[allow(dead_code)]
#[path = "../src/trace/version.rs"]
mod version;

// Include the actual GC implementation so deterministic race tests can run its test-only hook.
// The binary-facing tests exercise the real proof and stats decoders.
mod proof {
    use serde::Deserialize;
    use std::collections::BTreeMap;

    #[allow(dead_code)]
    #[derive(Deserialize)]
    struct Input {
        path: String,
        id: String,
    }

    #[allow(dead_code)]
    #[derive(Deserialize)]
    struct Proof {
        created: u64,
        argv: Vec<String>,
        env: BTreeMap<String, String>,
        inputs: Vec<Input>,
    }

    #[allow(dead_code)]
    #[derive(Deserialize)]
    struct ProofFile {
        v: u32,
        key: String,
        proofs: Vec<Proof>,
    }

    #[allow(dead_code)]
    #[derive(Deserialize)]
    struct SeenStat {
        size: u64,
        mtime_s: i64,
        hash: String,
        content: bool,
    }

    #[allow(dead_code)]
    #[derive(Deserialize)]
    struct StatsFile {
        v: u32,
        key: String,
        files: BTreeMap<String, SeenStat>,
    }

    pub fn readable_proof_key(bytes: &[u8]) -> Option<String> {
        let file: ProofFile = serde_json::from_slice(bytes).ok()?;
        (file.v == super::version::PROOF_VERSION).then_some(file.key)
    }

    pub fn readable_stats(bytes: &[u8], key: &str) -> bool {
        serde_json::from_slice::<StatsFile>(bytes).is_ok_and(|file| file.v == 1 && file.key == key)
    }

    pub fn sanitize(key: &str) -> String {
        key.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    }

    pub fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }
}

mod run {
    pub const DEFAULT_MAX_AGE: u64 = 7 * 24 * 60 * 60;
}

fn safe_workflow(value: &str) -> String {
    value.to_string()
}

#[allow(dead_code)]
#[path = "../src/gc.rs"]
mod gc;

use serde_json::json;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{symlink, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
    work: PathBuf,
    outside: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        // macOS commonly exposes the temp directory through /var, itself a link.
        let temp = fs::canonicalize(std::env::temp_dir()).unwrap();
        let root = temp.join(format!(
            "stoop-gc-security-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let work = root.join("work");
        let outside = root.join("outside");
        fs::create_dir(&work).unwrap();
        fs::create_dir(&outside).unwrap();
        Self {
            root,
            work,
            outside,
        }
    }

    fn store(&self, name: &str) -> PathBuf {
        self.work.join(name)
    }

    fn command(&self, store: &Path, age: &str, size: &str) -> Command {
        let mut command = support::stoop();
        command
            .current_dir(&self.work)
            .env_remove("STOOP_STORE")
            .env_remove("STOOP_SYNC")
            .args(["prune", "--local", "--store"])
            .arg(store)
            .args(["--max-age", age, "--max-size", size]);
        command
    }

    fn prune(&self, store: &Path, age: &str, size: &str) -> Output {
        self.command(store, age, size).output().unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn success(output: &Output) -> String {
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "{text}");
    text
}

fn create_store(store: &Path) {
    for name in ["proofs", "stats", "locks"] {
        fs::create_dir_all(store.join(name)).unwrap();
        assert_eq!(
            fs::metadata(store.join(name)).unwrap().dev(),
            fs::metadata(store).unwrap().dev()
        );
    }
}

fn proof_entry(created: u64) -> serde_json::Value {
    json!({"created": created, "argv": [], "env": {}, "inputs": []})
}

fn stats_body(key: &str) -> String {
    json!({"v": 1, "key": key, "files": {}}).to_string()
}

fn put_proof(store: &Path, key: &str, created: u64) {
    fs::write(
        store.join("proofs").join(format!("{key}.json")),
        json!({"v": version::PROOF_VERSION, "key": key, "proofs": [proof_entry(created)]})
            .to_string(),
    )
    .unwrap();
    fs::write(
        store.join("stats").join(format!("{key}.json")),
        stats_body(key),
    )
    .unwrap();
}

#[test]
fn linked_store_root_and_trailing_dot_refuse_without_touching_target() {
    let fixture = Fixture::new();
    let target = fixture.outside.join("store");
    create_store(&target);
    put_proof(&target, "expired", 1);
    let link = fixture.store("linked");
    symlink(&target, &link).unwrap();
    let proof = target.join("proofs/expired.json");
    let stats = target.join("stats/expired.json");
    let proof_before = fs::read(&proof).unwrap();
    let stats_before = fs::read(&stats).unwrap();

    for selected in [link.clone(), link.join(".")] {
        success(&fixture.prune(&selected, "1", "0"));
        assert_eq!(fs::read(&proof).unwrap(), proof_before);
        assert_eq!(fs::read(&stats).unwrap(), stats_before);
    }

    // Negative control: the same fixture is prunable when its real path is selected.
    success(&fixture.prune(&target, "1", "0"));
    assert!(!proof.exists());
    assert!(!stats.exists());
}

#[test]
fn linked_intermediate_stoop_component_is_refused() {
    let fixture = Fixture::new();
    let target = fixture.outside.join("dot-stoop");
    let external_store = target.join("store");
    create_store(&external_store);
    put_proof(&external_store, "expired", 1);
    symlink(&target, fixture.work.join(".stoop")).unwrap();

    success(&fixture.prune(&fixture.work.join(".stoop/store"), "1", "0"));
    assert!(external_store.join("proofs/expired.json").is_file());
    assert!(external_store.join("stats/expired.json").is_file());
}

#[test]
fn linked_proofs_directory_does_not_prune_the_link_target() {
    let fixture = Fixture::new();
    let store = fixture.store("store");
    create_store(&store);
    put_proof(&store, "expired", 1);
    let outside_proofs = fixture.outside.join("proofs");
    fs::rename(store.join("proofs"), &outside_proofs).unwrap();
    symlink(&outside_proofs, store.join("proofs")).unwrap();
    let before = fs::read(outside_proofs.join("expired.json")).unwrap();

    success(&fixture.prune(&store, "1", "0"));
    assert_eq!(
        fs::read(outside_proofs.join("expired.json")).unwrap(),
        before
    );
    assert!(store.join("stats/expired.json").is_file());
}

#[test]
fn linked_stats_directory_refuses_before_deleting_the_proof() {
    let fixture = Fixture::new();
    let store = fixture.store("store");
    create_store(&store);
    put_proof(&store, "expired", 1);
    let outside_stats = fixture.outside.join("stats");
    fs::rename(store.join("stats"), &outside_stats).unwrap();
    symlink(&outside_stats, store.join("stats")).unwrap();
    let proof_before = fs::read(store.join("proofs/expired.json")).unwrap();
    let stats_before = fs::read(outside_stats.join("expired.json")).unwrap();

    success(&fixture.prune(&store, "1", "0"));
    assert_eq!(
        fs::read(store.join("proofs/expired.json")).unwrap(),
        proof_before
    );
    assert_eq!(
        fs::read(outside_stats.join("expired.json")).unwrap(),
        stats_before
    );
}

#[test]
fn linked_locks_directory_refuses_before_deleting_the_proof() {
    let fixture = Fixture::new();
    let store = fixture.store("store");
    create_store(&store);
    put_proof(&store, "expired", 1);
    let outside_locks = fixture.outside.join("locks");
    fs::rename(store.join("locks"), &outside_locks).unwrap();
    fs::write(outside_locks.join("expired.lock"), b"outside lock").unwrap();
    symlink(&outside_locks, store.join("locks")).unwrap();

    success(&fixture.prune(&store, "1", "0"));
    assert!(store.join("proofs/expired.json").is_file());
    assert!(store.join("stats/expired.json").is_file());
    assert_eq!(
        fs::read(outside_locks.join("expired.lock")).unwrap(),
        b"outside lock"
    );
}

#[test]
fn retargeting_proofs_after_listing_does_not_mutate_either_directory() {
    let fixture = Fixture::new();
    let store = fixture.store("store");
    create_store(&store);
    put_proof(&store, "expired", 1);
    let original = fs::read(store.join("proofs/expired.json")).unwrap();
    let stats = fs::read(store.join("stats/expired.json")).unwrap();
    let moved = fixture.outside.join("moved-proofs");
    let bait = fixture.outside.join("bait-proofs");
    fs::create_dir(&bait).unwrap();
    fs::write(bait.join("expired.json"), &original).unwrap();
    let proofs = store.join("proofs");
    let moved_for_hook = moved.clone();
    let bait_for_hook = bait.clone();
    gc::set_test_hook(move |phase| {
        if phase == "listed" {
            fs::rename(&proofs, &moved_for_hook).unwrap();
            symlink(&bait_for_hook, &proofs).unwrap();
        }
    });

    gc::prune(&store, Some(1), Some(0), &fixture.work);
    assert_eq!(fs::read(moved.join("expired.json")).unwrap(), original);
    assert_eq!(fs::read(bait.join("expired.json")).unwrap(), original);
    assert_eq!(fs::read(store.join("stats/expired.json")).unwrap(), stats);
}

#[test]
fn refreshed_key_after_size_ranking_is_not_evicted() {
    let fixture = Fixture::new();
    let store = fixture.store("store");
    create_store(&store);
    put_proof(&store, "refresh", 1);
    let proof_path = store.join("proofs/refresh.json");
    let for_hook = proof_path.clone();
    let mut ran = false;
    gc::set_test_hook(move |phase| {
        if phase == "ranked" && !ran {
            ran = true;
            fs::write(
                &for_hook,
                json!({
                    "v": version::PROOF_VERSION,
                    "key": "refresh",
                    "proofs": [proof_entry(500)]
                })
                .to_string(),
            )
            .unwrap();
        }
    });

    gc::prune(&store, Some(0), Some(0), &fixture.work);
    let value: serde_json::Value = serde_json::from_slice(&fs::read(&proof_path).unwrap()).unwrap();
    assert_eq!(value["proofs"][0]["created"], 500);
    assert!(store.join("stats/refresh.json").is_file());
}

#[test]
fn held_writer_lock_and_unrecognized_data_survive_age_and_size_pruning() {
    let fixture = Fixture::new();
    let store = fixture.store("store");
    create_store(&store);
    put_proof(&store, "busy", 1);
    put_proof(&store, "free", 1);
    fs::create_dir(store.join("residual")).unwrap();
    fs::write(store.join("residual/unknown"), vec![7u8; 2050]).unwrap();
    fs::write(store.join("proofs/busy.tmp1234"), b"writer temporary").unwrap();
    let lock_path = store.join("locks/busy.lock");
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    lock.lock().unwrap();
    let inode = lock.metadata().unwrap().ino();
    let busy_proof = fs::read(store.join("proofs/busy.json")).unwrap();
    let busy_stats = fs::read(store.join("stats/busy.json")).unwrap();

    let text = success(&fixture.prune(&store, "1", "0"));
    assert_eq!(
        fs::read(store.join("proofs/busy.json")).unwrap(),
        busy_proof
    );
    assert_eq!(fs::read(store.join("stats/busy.json")).unwrap(), busy_stats);
    assert!(
        !store.join("proofs/free.json").exists(),
        "the unlocked key should be pruned"
    );
    assert!(!store.join("stats/free.json").exists());
    assert_eq!(fs::metadata(&lock_path).unwrap().ino(), inode);
    assert_eq!(
        fs::read(store.join("proofs/busy.tmp1234")).unwrap(),
        b"writer temporary"
    );
    assert_eq!(
        fs::read(store.join("residual/unknown")).unwrap(),
        vec![7u8; 2050]
    );
    let remaining = [
        "proofs/busy.json",
        "stats/busy.json",
        "locks/busy.lock",
        "locks/free.lock",
        "proofs/busy.tmp1234",
        "residual/unknown",
    ]
    .iter()
    .map(|name| fs::metadata(store.join(name)).unwrap().len())
    .sum::<u64>();
    let over_kib = remaining.div_ceil(1024);
    assert!(text.contains(&format!(
        "stoop: store is still {over_kib} KiB over the 0 KiB limit (kept: unrecognized files, locked keys)"
    )), "{text}");

    // Negative control: releasing the same inode makes this key eligible for pruning.
    drop(lock);
    success(&fixture.prune(&store, "1", "0"));
    assert!(!store.join("proofs/busy.json").exists());
    assert!(!store.join("stats/busy.json").exists());
    assert_eq!(fs::metadata(&lock_path).unwrap().ino(), inode);
    assert!(store.join("proofs/busy.tmp1234").exists());
    assert!(store.join("residual/unknown").exists());
}

#[test]
fn negative_control_size_prunes_the_oldest_unlocked_key_first() {
    let fixture = Fixture::new();
    let store = fixture.store("store");
    create_store(&store);
    put_proof(&store, "old", 1);
    put_proof(&store, "new", 1000);
    let total = [
        "proofs/old.json",
        "proofs/new.json",
        "stats/old.json",
        "stats/new.json",
    ]
    .iter()
    .map(|name| fs::metadata(store.join(name)).unwrap().len())
    .sum::<u64>();

    success(&fixture.prune(&store, "0", &(total - 1).to_string()));
    assert!(!store.join("proofs/old.json").exists());
    assert!(!store.join("stats/old.json").exists());
    assert!(store.join("proofs/new.json").exists());
    assert!(store.join("stats/new.json").exists());
}

#[test]
fn hardlinked_sidecar_refuses_deletion_without_mutating_the_other_link() {
    let fixture = Fixture::new();
    let store = fixture.store("store");
    create_store(&store);
    put_proof(&store, "expired", 1);
    let sidecar = store.join("stats/expired.json");
    let outside = fixture.outside.join("sidecar");
    let before = fs::read(&sidecar).unwrap();
    fs::hard_link(&sidecar, &outside).unwrap();

    success(&fixture.prune(&store, "1", "0"));
    assert!(store.join("proofs/expired.json").exists());
    assert_eq!(fs::read(&outside).unwrap(), before);
    assert!(sidecar.exists());

    // Negative control: once the sidecar has one link it and the proof can be removed.
    fs::remove_file(&outside).unwrap();
    success(&fixture.prune(&store, "1", "0"));
    assert!(!store.join("proofs/expired.json").exists());
    assert!(!sidecar.exists());
}

#[test]
fn parent_component_after_link_is_not_normalized_into_an_authorized_store() {
    let fixture = Fixture::new();
    let store = fixture.store("store");
    create_store(&store);
    put_proof(&store, "expired", 1);
    fs::create_dir(fixture.work.join("real")).unwrap();
    symlink(fixture.work.join("real"), fixture.work.join("link")).unwrap();
    let selected = fixture.work.join("link/../store");

    success(&fixture.prune(&selected, "1", "0"));
    assert!(store.join("proofs/expired.json").exists());
    assert!(store.join("stats/expired.json").exists());

    // Negative control: the actual directory, without the unsafe route, is pruned.
    success(&fixture.prune(&store, "1", "0"));
    assert!(!store.join("proofs/expired.json").exists());
    assert!(!store.join("stats/expired.json").exists());
}

#[test]
fn linked_proof_file_and_sidecar_are_not_followed() {
    let fixture = Fixture::new();
    let store = fixture.store("store");
    create_store(&store);
    put_proof(&store, "proof_link", 1);
    put_proof(&store, "stats_link", 1);

    let external_proof = fixture.outside.join("proof.json");
    fs::rename(store.join("proofs/proof_link.json"), &external_proof).unwrap();
    symlink(&external_proof, store.join("proofs/proof_link.json")).unwrap();
    let external_stats = fixture.outside.join("stats.json");
    fs::rename(store.join("stats/stats_link.json"), &external_stats).unwrap();
    symlink(&external_stats, store.join("stats/stats_link.json")).unwrap();
    let proof_before = fs::read(&external_proof).unwrap();
    let stats_before = fs::read(&external_stats).unwrap();

    success(&fixture.prune(&store, "1", "0"));
    assert_eq!(fs::read(&external_proof).unwrap(), proof_before);
    assert_eq!(fs::read(&external_stats).unwrap(), stats_before);
    assert!(store.join("stats/proof_link.json").exists());
    assert!(store.join("proofs/stats_link.json").exists());
}

#[test]
fn changed_proof_with_same_newest_timestamp_is_not_evicted() {
    let fixture = Fixture::new();
    let store = fixture.store("store");
    create_store(&store);
    put_proof(&store, "refresh", 1000);
    let proof_path = store.join("proofs/refresh.json");
    let for_hook = proof_path.clone();
    let mut ran = false;
    gc::set_test_hook(move |phase| {
        if phase == "ranked" && !ran {
            ran = true;
            fs::write(
                &for_hook,
                json!({
                    "v": version::PROOF_VERSION,
                    "key": "refresh",
                    "proofs": [proof_entry(1000), proof_entry(900)]
                })
                .to_string(),
            )
            .unwrap();
        }
    });

    gc::prune(&store, Some(0), Some(0), &fixture.work);
    let value: serde_json::Value = serde_json::from_slice(&fs::read(proof_path).unwrap()).unwrap();
    assert_eq!(value["proofs"].as_array().unwrap().len(), 2);
    assert!(store.join("stats/refresh.json").exists());
}

#[test]
fn unsupported_proof_after_lock_is_not_evicted() {
    let fixture = Fixture::new();
    let store = fixture.store("store");
    create_store(&store);
    put_proof(&store, "refresh", 1);
    let proof_path = store.join("proofs/refresh.json");
    let sidecar_path = store.join("stats/refresh.json");
    let expected = json!({
        "v": version::PROOF_VERSION + 1,
        "key": "refresh",
        "proofs": [proof_entry(1)]
    })
    .to_string()
    .into_bytes();
    let sidecar_before = fs::read(&sidecar_path).unwrap();
    let for_hook = proof_path.clone();
    let replacement = expected.clone();
    let mut replaced = false;
    gc::set_test_hook(move |phase| {
        if phase == "locked" && !replaced {
            fs::write(&for_hook, &replacement).unwrap();
            replaced = true;
        }
    });

    // Exercise eviction on the first lock, rather than relying on a later size-pass lock.
    gc::prune(&store, Some(1), Some(u64::MAX), &fixture.work);
    let after = fs::read(proof_path);
    assert!(
        matches!(&after, Ok(bytes) if bytes == &expected),
        "the unsupported replacement was not preserved: {after:?}"
    );
    assert_eq!(fs::read(sidecar_path).unwrap(), sidecar_before);
}

fn assert_residual_size(text: &str, paths: &[&Path]) {
    let bytes: u64 = paths
        .iter()
        .map(|path| fs::metadata(path).unwrap().len())
        .sum();
    let kib = bytes.div_ceil(1024);
    assert!(
        text.contains(&format!(
            "stoop: store is still {kib} KiB over the 0 KiB limit"
        )),
        "{text}"
    );
}

#[test]
fn newer_proof_envelope_survives_age_and_size_eviction() {
    for (age, size) in [("1s", "1000000"), ("0", "0")] {
        let fixture = Fixture::new();
        let store = fixture.store("store");
        create_store(&store);
        put_proof(&store, "future", 1);
        put_proof(&store, "supported", 1);
        let proof_path = store.join("proofs/future.json");
        let sidecar_path = store.join("stats/future.json");
        let future = json!({
            "v": version::PROOF_VERSION + 1,
            "key": "future",
            "proofs": [proof_entry(1)]
        })
        .to_string()
        .into_bytes();
        fs::write(&proof_path, &future).unwrap();
        let sidecar_before = fs::read(&sidecar_path).unwrap();
        assert_eq!(
            fs::metadata(&store).unwrap().dev(),
            fs::metadata(&proof_path).unwrap().dev()
        );

        let text = success(&fixture.prune(&store, age, size));
        assert!(
            proof_path.exists(),
            "future proof was removed for age={age} size={size}"
        );
        assert_eq!(fs::read(&proof_path).unwrap(), future);
        assert_eq!(fs::read(&sidecar_path).unwrap(), sidecar_before);
        assert!(!store.join("proofs/supported.json").exists());
        assert!(!store.join("stats/supported.json").exists());
        assert!(text.contains("pruned 1 proofs"), "{text}");
        if size == "0" {
            assert_residual_size(&text, &[&proof_path, &sidecar_path]);
        }
    }
}

#[test]
fn malformed_proof_entries_survive_age_and_size_eviction() {
    for (age, size) in [("1s", "1000000"), ("0", "0")] {
        let fixture = Fixture::new();
        let store = fixture.store("store");
        create_store(&store);
        let cases = [
            (
                "missing-created",
                json!({"argv": [], "env": {}, "inputs": []}),
            ),
            (
                "string-created",
                json!({"created": "1", "argv": [], "env": {}, "inputs": []}),
            ),
            (
                "negative-created",
                json!({"created": -1, "argv": [], "env": {}, "inputs": []}),
            ),
            (
                "fractional-created",
                json!({"created": 1.5, "argv": [], "env": {}, "inputs": []}),
            ),
            (
                "missing-argv",
                json!({"created": 1, "env": {}, "inputs": []}),
            ),
            (
                "bad-env",
                json!({"created": 1, "argv": [], "env": {"BAD": 1}, "inputs": []}),
            ),
            (
                "bad-input",
                json!({"created": 1, "argv": [], "env": {}, "inputs": [{}]}),
            ),
            (
                "bad-optional",
                json!({"created": 1, "argv": [], "env": {}, "inputs": [], "outputs": "bad"}),
            ),
        ];
        let mut preserved = Vec::new();
        for (key, invalid_entry) in cases {
            put_proof(&store, key, 1);
            let proof_path = store.join("proofs").join(format!("{key}.json"));
            let sidecar_path = store.join("stats").join(format!("{key}.json"));
            let body = json!({
                "v": version::PROOF_VERSION,
                "key": key,
                "proofs": [proof_entry(1), invalid_entry]
            })
            .to_string()
            .into_bytes();
            fs::write(&proof_path, &body).unwrap();
            let sidecar = fs::read(&sidecar_path).unwrap();
            preserved.push((proof_path, body, sidecar_path, sidecar));
        }
        put_proof(&store, "supported", 1);

        let text = success(&fixture.prune(&store, age, size));
        let mut residual = Vec::new();
        for (proof_path, body, sidecar_path, sidecar) in &preserved {
            assert!(
                proof_path.exists(),
                "{} was removed for age={age} size={size}",
                proof_path.display()
            );
            assert_eq!(fs::read(proof_path).unwrap(), *body);
            assert_eq!(fs::read(sidecar_path).unwrap(), *sidecar);
            residual.push(proof_path.as_path());
            residual.push(sidecar_path.as_path());
        }
        assert!(!store.join("proofs/supported.json").exists());
        assert!(!store.join("stats/supported.json").exists());
        assert!(text.contains("pruned 1 proofs"), "{text}");
        if size == "0" {
            assert_residual_size(&text, &residual);
        }
    }
}

#[test]
fn unsupported_and_foreign_sidecars_survive_age_and_size_eviction() {
    for (age, size) in [("1s", "1000000"), ("0", "0")] {
        let fixture = Fixture::new();
        let store = fixture.store("store");
        create_store(&store);
        let cases = [
            (
                "future",
                json!({"v": 2, "key": "future", "files": {}}).to_string(),
            ),
            (
                "foreign",
                json!({"v": 1, "key": "other", "files": {}}).to_string(),
            ),
            (
                "bad-files",
                json!({"v": 1, "key": "bad-files", "files": []}).to_string(),
            ),
            (
                "bad-stat",
                json!({"v": 1, "key": "bad-stat", "files": {"x": {"size": "bad", "mtime_s": 1, "hash": "h", "content": true}}}).to_string(),
            ),
            ("malformed", "not json".to_string()),
        ];
        let mut retained = Vec::new();
        for (key, body) in cases {
            put_proof(&store, key, 1);
            let path = store.join("stats").join(format!("{key}.json"));
            fs::write(&path, body.as_bytes()).unwrap();
            retained.push((key, path, body));
        }
        put_proof(&store, "supported", 1);
        fs::write(
            store.join("stats/supported.json"),
            json!({
                "v": 1,
                "key": "supported",
                "files": {
                    "input": {
                        "size": 12,
                        "mtime_s": -1,
                        "hash": "observed",
                        "content": true
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let text = success(&fixture.prune(&store, age, size));
        let mut residual = Vec::new();
        for (key, path, body) in &retained {
            assert!(!store.join("proofs").join(format!("{key}.json")).exists());
            assert!(
                path.exists(),
                "sidecar {key} was removed for age={age} size={size}"
            );
            assert_eq!(fs::read(path).unwrap(), body.as_bytes());
            residual.push(path.as_path());
        }
        assert!(!store.join("proofs/supported.json").exists());
        assert!(!store.join("stats/supported.json").exists());
        assert!(text.contains("pruned 6 proofs"), "{text}");
        if size == "0" {
            assert_residual_size(&text, &residual);
        }
    }
}

#[test]
fn age_pruning_preserves_unknown_fields_on_supported_proofs() {
    let fixture = Fixture::new();
    let store = fixture.store("store");
    create_store(&store);
    put_proof(&store, "mixed", 1);
    let path = store.join("proofs/mixed.json");
    let mut recent = proof_entry(proof::now());
    recent["extra"] = json!({"nested": "retained"});
    fs::write(
        &path,
        json!({
            "v": version::PROOF_VERSION,
            "key": "mixed",
            "extra": ["retained"],
            "proofs": [proof_entry(1), recent]
        })
        .to_string(),
    )
    .unwrap();

    let text = success(&fixture.prune(&store, "1s", "1000000"));
    assert!(text.contains("pruned 1 proofs"), "{text}");
    let remaining: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(remaining["extra"], json!(["retained"]));
    assert_eq!(remaining["proofs"].as_array().unwrap().len(), 1);
    assert_eq!(
        remaining["proofs"][0]["extra"],
        json!({"nested": "retained"})
    );
    assert!(store.join("stats/mixed.json").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn real_recorded_proof_can_be_size_pruned() {
    let fixture = Fixture::new();
    let store = fixture.store("store");
    fs::write(fixture.work.join("input"), "fixture").unwrap();
    let mut command = support::stoop();
    let output = command
        .clear_stoop_env()
        .current_dir(&fixture.work)
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &fixture.work)
        .env("STOOP_STORE", &store)
        .args(["run", "--root"])
        .arg(&fixture.work)
        .args(["--key", "real", "--", "sh", "-c", "cat input >/dev/null"])
        .output()
        .unwrap();
    success(&output);
    let proof_path = store.join("proofs/real.json");
    let recorded: serde_json::Value =
        serde_json::from_slice(&fs::read(&proof_path).expect("a real proof was recorded")).unwrap();
    assert_eq!(
        recorded["v"].as_u64(),
        Some(u64::from(version::PROOF_VERSION))
    );
    assert!(!recorded["proofs"].as_array().unwrap().is_empty());

    let text = success(&fixture.prune(&store, "0", "0"));
    assert!(text.contains("pruned 1 proofs"), "{text}");
    assert!(!proof_path.exists());
    assert!(!store.join("stats/real.json").exists());
}

#[test]
fn malformed_proof_envelopes_survive_age_and_size_eviction() {
    for (age, size) in [("1s", "1000000"), ("0", "0")] {
        let fixture = Fixture::new();
        let store = fixture.store("store");
        create_store(&store);
        let cases = [
            (
                "missing-version",
                json!({"key": "missing-version", "proofs": [proof_entry(1)]}).to_string(),
            ),
            (
                "old-version",
                json!({"v": version::PROOF_VERSION - 1, "key": "old-version", "proofs": [proof_entry(1)]}).to_string(),
            ),
            (
                "foreign-key",
                json!({"v": version::PROOF_VERSION, "key": "other", "proofs": [proof_entry(1)]}).to_string(),
            ),
            (
                "bad-array",
                json!({"v": version::PROOF_VERSION, "key": "bad-array", "proofs": null}).to_string(),
            ),
            (
                "duplicate-version",
                format!(
                    "{{\"v\":{},\"v\":{},\"key\":\"duplicate-version\",\"proofs\":[{}]}}",
                    version::PROOF_VERSION,
                    version::PROOF_VERSION,
                    proof_entry(1)
                ),
            ),
            ("malformed-json", "{".to_string()),
        ];
        let mut retained = Vec::new();
        for (key, body) in cases {
            put_proof(&store, key, 1);
            let proof_path = store.join("proofs").join(format!("{key}.json"));
            let sidecar_path = store.join("stats").join(format!("{key}.json"));
            fs::write(&proof_path, body.as_bytes()).unwrap();
            let sidecar = fs::read(&sidecar_path).unwrap();
            retained.push((proof_path, body, sidecar_path, sidecar));
        }
        put_proof(&store, "supported", 1);

        let text = success(&fixture.prune(&store, age, size));
        let mut residual = Vec::new();
        for (proof_path, body, sidecar_path, sidecar) in &retained {
            assert!(
                proof_path.exists(),
                "{} was removed for age={age} size={size}",
                proof_path.display()
            );
            assert_eq!(fs::read(proof_path).unwrap(), body.as_bytes());
            assert_eq!(fs::read(sidecar_path).unwrap(), *sidecar);
            residual.push(proof_path.as_path());
            residual.push(sidecar_path.as_path());
        }
        assert!(!store.join("proofs/supported.json").exists());
        assert!(!store.join("stats/supported.json").exists());
        assert!(text.contains("pruned 1 proofs"), "{text}");
        if size == "0" {
            assert_residual_size(&text, &residual);
        }
    }
}

#[test]
fn substituted_unsupported_sidecar_refuses_proof_deletion() {
    let fixture = Fixture::new();
    let store = fixture.store("store");
    create_store(&store);
    put_proof(&store, "expired", 1);
    let proof_path = store.join("proofs/expired.json");
    let sidecar_path = store.join("stats/expired.json");
    fs::write(&sidecar_path, stats_body("other")).unwrap();
    let proof_before = fs::read(&proof_path).unwrap();
    let sidecar_before = fs::read(&sidecar_path).unwrap();
    let outside = fixture.outside.join("sidecar");
    let for_hook = sidecar_path.clone();
    let outside_for_hook = outside.clone();
    let mut swapped = false;
    gc::set_test_hook(move |phase| {
        if phase == "sidecar-pinned" && !swapped {
            swapped = true;
            fs::rename(&for_hook, &outside_for_hook).unwrap();
            symlink(&outside_for_hook, &for_hook).unwrap();
        }
    });

    gc::prune(&store, Some(1), Some(1000000), &fixture.work);
    assert_eq!(fs::read(proof_path).unwrap(), proof_before);
    assert_eq!(fs::read(outside).unwrap(), sidecar_before);
    assert!(fs::symlink_metadata(sidecar_path)
        .unwrap()
        .file_type()
        .is_symlink());
}

#[test]
fn fifo_proof_is_rejected_without_blocking_other_keys() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::FileTypeExt;
    use std::process::Stdio;
    use std::time::Duration;

    let fixture = Fixture::new();
    let store = fixture.store("store");
    create_store(&store);
    put_proof(&store, "regular", 1);
    let fifo = store.join("proofs/fifo.json");
    let path = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: the path is a valid fixture-local NUL-terminated name.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);

    let mut child = fixture
        .command(&store, "1", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut finished = false;
    for _ in 0..200 {
        if child.try_wait().unwrap().is_some() {
            finished = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if !finished {
        child.kill().unwrap();
    }
    let output = child.wait_with_output().unwrap();
    assert!(finished, "prune blocked opening a FIFO");
    success(&output);
    assert!(fs::symlink_metadata(&fifo).unwrap().file_type().is_fifo());
    // Negative control: another, regular proof in the same scan was deleted.
    assert!(!store.join("proofs/regular.json").exists());
    assert!(!store.join("stats/regular.json").exists());
}

#[test]
fn over_limit_warning_reports_nonzero_limit_and_rounds_up_excess() {
    let fixture = Fixture::new();
    let store = fixture.store("store");
    create_store(&store);
    let unknown = store.join("unrecognized");
    fs::write(&unknown, vec![9u8; 4098]).unwrap();

    let text = success(&fixture.prune(&store, "0", "1024"));
    assert!(
        text.contains(
            "stoop: store is still 4 KiB over the 1 KiB limit (kept: unrecognized files, locked keys)"
        ),
        "{text}"
    );
    assert_eq!(fs::read(unknown).unwrap(), vec![9u8; 4098]);
}

fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn change_fixture_owner(file: &fs::File, test_name: &str) -> bool {
    use std::os::fd::AsRawFd;

    // Only change fixture-owned inodes, and only attempt it when running as root.
    let effective_uid = unsafe { libc::geteuid() };
    if effective_uid != 0 {
        eprintln!("SKIP {test_name}: changing the fixture owner requires a root test process");
        return false;
    }
    let different_uid: libc::uid_t = 1;
    // SAFETY: file is an open fixture inode; the group is unchanged.
    if unsafe { libc::fchown(file.as_raw_fd(), different_uid, libc::gid_t::MAX) } != 0 {
        eprintln!(
            "SKIP {test_name}: fchown is not permitted: {}",
            std::io::Error::last_os_error()
        );
        return false;
    }
    if file.metadata().unwrap().uid() != different_uid {
        eprintln!("SKIP {test_name}: the filesystem did not retain the requested owner");
        return false;
    }
    true
}

#[test]
fn foreign_owned_store_is_refused() {
    let fixture = Fixture::new();
    let root = fs::metadata("/").unwrap();
    let effective_uid = unsafe { libc::geteuid() };
    if root.uid() != effective_uid && root.mode() & 0o022 == 0 {
        // Selecting / is safe here: the independent repository-ancestor check also refuses it.
        let text = success(&fixture.prune(Path::new("/"), "1", "0"));
        assert!(
            text.contains("unsafe store directory type, owner or permissions"),
            "{text}"
        );
        return;
    }

    let store = fixture.store("foreign-store");
    create_store(&store);
    put_proof(&store, "expired", 1);
    for name in ["", "proofs", "stats", "locks"] {
        set_mode(&store.join(name), 0o700);
    }
    for name in ["proofs/expired.json", "stats/expired.json"] {
        set_mode(&store.join(name), 0o600);
    }
    let directory = fs::File::open(&store).unwrap();
    if !change_fixture_owner(&directory, "foreign_owned_store_is_refused") {
        return;
    }
    let text = success(&fixture.prune(&store, "1", "0"));
    assert!(
        text.contains("unsafe store directory type, owner or permissions"),
        "{text}"
    );
    assert!(store.join("proofs/expired.json").exists());
    assert!(store.join("stats/expired.json").exists());
}

#[test]
fn regular_file_owner_guard_refuses_foreign_inode() {
    let fixture = Fixture::new();
    let path = fixture.work.join("file");
    fs::write(&path, b"fixture").unwrap();
    set_mode(&path, 0o600);
    let file = fs::File::open(&path).unwrap();
    // Negative control: the same regular, singly linked file is accepted while owned by us.
    assert!(gc::check_file_for_test(&file).is_ok());
    if !change_fixture_owner(&file, "regular_file_owner_guard_refuses_foreign_inode") {
        return;
    }
    let meta = file.metadata().unwrap();
    assert_ne!(meta.uid(), unsafe { libc::geteuid() });
    assert!(meta.is_file());
    assert_eq!(meta.mode() & 0o022, 0);
    assert_eq!(meta.nlink(), 1);
    assert_eq!(
        gc::check_file_for_test(&file).unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
}

#[test]
fn recursive_size_refuses_foreign_owned_entry_before_pruning() {
    let fixture = Fixture::new();
    let store = fixture.store("store");
    create_store(&store);
    put_proof(&store, "expired", 1);
    let residual = store.join("residual");
    fs::create_dir(&residual).unwrap();
    let foreign = residual.join("foreign");
    fs::write(&foreign, b"foreign data").unwrap();
    for name in ["", "proofs", "stats", "locks", "residual"] {
        set_mode(&store.join(name), 0o700);
    }
    for name in [
        "proofs/expired.json",
        "stats/expired.json",
        "residual/foreign",
    ] {
        set_mode(&store.join(name), 0o600);
    }
    let file = fs::File::open(&foreign).unwrap();
    if !change_fixture_owner(
        &file,
        "recursive_size_refuses_foreign_owned_entry_before_pruning",
    ) {
        return;
    }
    assert_ne!(file.metadata().unwrap().uid(), unsafe { libc::geteuid() });
    let text = success(&fixture.prune(&store, "1", "0"));
    assert!(
        text.contains("store entry is not owned by the effective user"),
        "{text}"
    );
    assert!(store.join("proofs/expired.json").exists());
    assert!(store.join("stats/expired.json").exists());
}

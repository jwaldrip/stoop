//! Compatibility with the published 0.6.1 binary. CI supplies a checksum-verified Linux binary.
#![cfg(target_os = "linux")]

mod support;
use support::ClearStoopEnv;

use std::fs;
use std::path::Path;
use std::process::Output;

fn run(binary: &Path, root: &Path, store: &Path, mark: &Path) -> Output {
    let output = support::command(binary)
        .current_dir(root)
        .clear_stoop_env()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", root)
        .env("STOOP_STORE", store)
        .args(["run", "--root", ".", "--key", "compat", "--"])
        .args(["sh", "-c", "printf x >> \"$1\"", "sh"])
        .arg(mark)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[test]
#[ignore = "requires the checksum-verified published v0.6.1 binary"]
fn published_version_eight_and_version_nine_reject_each_others_proofs() {
    let legacy = std::env::var_os("STOOP_V061_BINARY")
        .expect("CI must supply the checksum-verified v0.6.1 binary");
    let root = std::env::temp_dir().join(format!("stoop-legacy-compat-{}", std::process::id()));
    fs::create_dir_all(root.join("repo")).unwrap();
    let repo = root.join("repo");
    let store = root.join("store");
    let mark = root.join("marker");
    let current = support::stoop().get_program().to_owned();
    let old = Path::new(&legacy);
    let version = || {
        let bytes = fs::read(store.join("proofs/compat.json")).unwrap();
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["v"]
            .as_u64()
            .unwrap()
    };

    let first = run(old, &repo, &store, &mark);
    assert!(String::from_utf8_lossy(&first.stderr).contains("stoop: recorded "));
    assert_eq!(version(), 8);
    let warm = run(old, &repo, &store, &mark);
    assert!(String::from_utf8_lossy(&warm.stderr).contains("stoop: skip"));
    assert_eq!(fs::read_to_string(&mark).unwrap(), "x");
    let new = run(Path::new(&current), &repo, &store, &mark);
    assert!(String::from_utf8_lossy(&new.stderr).contains("stoop: recorded "));
    assert_eq!(version(), 9);
    assert_eq!(fs::read_to_string(&mark).unwrap(), "xx");
    let warm = run(Path::new(&current), &repo, &store, &mark);
    assert!(String::from_utf8_lossy(&warm.stderr).contains("stoop: skip"));
    let old_again = run(old, &repo, &store, &mark);
    assert!(String::from_utf8_lossy(&old_again.stderr).contains("stoop: recorded "));
    assert_eq!(version(), 8);
    assert_eq!(fs::read_to_string(&mark).unwrap(), "xxx");
    let warm = run(old, &repo, &store, &mark);
    assert!(String::from_utf8_lossy(&warm.stderr).contains("stoop: skip"));
    fs::remove_dir_all(root).unwrap();
}

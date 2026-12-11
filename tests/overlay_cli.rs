//! End-to-end checks for the default overlay and its doctor probe.

mod support;

use std::fs;
use std::path::PathBuf;
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

static NEXT: AtomicUsize = AtomicUsize::new(0);
static SERIAL: Mutex<()> = Mutex::new(());

struct Workspace(PathBuf);

impl Workspace {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "stoop-overlay-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        let path = fs::canonicalize(path).unwrap();
        fs::write(path.join("in.txt"), "in").unwrap();
        Self(path)
    }

    fn stoop(&self, args: &[&str]) -> Output {
        support::stoop()
            .args(args)
            .current_dir(&self.0)
            .env("STOOP_STORE", self.0.join("store"))
            .env_remove("STOOP_OFF")
            .env_remove("STOOP_FULL")
            .env_remove("GITHUB_ACTIONS")
            .output()
            .unwrap()
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn default_overlay_records_then_reuses_a_proof() {
    if support::observer() != support::Observer::Overlay {
        return;
    }
    let _serial = SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let w = Workspace::new();
    #[cfg(windows)]
    let command = ["cmd", "/c", "type in.txt > out.txt"];
    #[cfg(not(windows))]
    let command = ["/bin/sh", "-c", "cat in.txt > out.txt"];
    let args = ["run", "--root", ".", "--key", "overlay-cli", "--"];
    let args: Vec<_> = args.into_iter().chain(command).collect();

    let first = w.stoop(&args);
    let first_error = String::from_utf8_lossy(&first.stderr);
    assert!(first.status.success(), "{first_error}");
    assert!(first_error.contains("stoop: recorded"), "{first_error}");
    assert_eq!(fs::read_to_string(w.0.join("out.txt")).unwrap(), "in");

    let second = w.stoop(&args);
    let second_error = String::from_utf8_lossy(&second.stderr);
    assert!(second.status.success(), "{second_error}");
    assert!(second_error.contains("stoop: skip"), "{second_error}");
}

#[test]
fn doctor_reports_the_overlay_probe() {
    if support::observer() != support::Observer::Overlay {
        return;
    }
    let _serial = SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let w = Workspace::new();
    let out = w.stoop(&["doctor"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.lines().any(|line| line.starts_with("stoop: overlay")
            && line.ends_with(": available (probe content recorded)")),
        "{stdout}"
    );
    println!("{}", stdout.trim());
}

//! Outputs are captured by default: a run that names no roots keeps what it created, through the
//! real recorder. `--restore` and `STOOP_RESTORE` stay strict, and `--no-outputs` turns it off.
#![cfg(unix)]

mod common;
mod support;

use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Workspace {
    root: PathBuf,
    counter: PathBuf,
}

impl Workspace {
    fn new() -> Self {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("stoop-default-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("work");
        fs::create_dir_all(&root).unwrap();
        // Outside the root, so counting the runs is not itself an output of the run.
        let counter = base.join("runs");
        Self { root, counter }
    }

    fn base(&self) -> &std::path::Path {
        self.root.parent().unwrap()
    }

    fn command(&self, verb: &str, opts: &[&str], script: &str) -> std::process::Command {
        let mut command = support::stoop();
        command
            .current_dir(&self.root)
            .env("STOOP_LEARN_VOLATILE", "0")
            .env("STOOP_REPORT", "off")
            .env_remove("GITHUB_ACTIONS")
            .env_remove("CI")
            .env_remove("STOOP_STORE")
            .env_remove("STOOP_RESTORE")
            .env_remove("STOOP_OUTPUTS_STORE")
            .env_remove("STOOP_OUTPUTS_RELAY")
            .env_remove("STOOP_NO_OUTPUTS")
            .env_remove("STOOP_FULL")
            .env_remove("STOOP_OFF")
            .args([verb, "--key", "default", "--ignore-env", "STOOP_FULL"])
            .args(opts)
            .args(["--", "sh", "-c"])
            .arg(format!(
                "{script}\nprintf x >> '{}'",
                self.counter.display()
            ));
        command
    }

    fn run(&self, opts: &[&str], script: &str) -> Output {
        self.command("run", opts, script).output().unwrap()
    }

    fn runs(&self) -> usize {
        fs::read(&self.counter).map_or(0, |bytes| bytes.len())
    }

    fn proofs(&self) -> Vec<Value> {
        let bytes = fs::read(self.root.join(".stoop/proofs/default.json")).unwrap();
        serde_json::from_slice::<Value>(&bytes).unwrap()["proofs"]
            .as_array()
            .unwrap()
            .clone()
    }

    fn proof(&self) -> Value {
        self.proofs()[0].clone()
    }

    fn stored_objects(&self) -> usize {
        fn count(dir: &std::path::Path) -> usize {
            fs::read_dir(dir).map_or(0, |entries| {
                entries
                    .flatten()
                    .map(|entry| {
                        let path = entry.path();
                        if path.is_dir() {
                            count(&path)
                        } else {
                            1
                        }
                    })
                    .sum()
            })
        }
        count(&self.root.join(".stoop/outputs/v1/objects"))
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.base());
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn passed(output: &Output) {
    assert!(output.status.success(), "{}", stderr(output));
}

const MAKE: &str =
    "mkdir -p out/sub; printf one > out/a; printf two > out/sub/b; printf three > loose.txt";

#[test]
fn a_run_that_names_nothing_keeps_what_it_created_and_restores_it() {
    let work = Workspace::new();
    let first = work.run(&[], MAKE);
    passed(&first);
    assert!(
        stderr(&first).contains("stoop: stored "),
        "{}",
        stderr(&first)
    );
    assert_eq!(work.runs(), 1);

    let proof = work.proof();
    assert_eq!(proof["restore"]["derived"], json!(true), "{proof}");
    // The directory is one root however much is under it; the file in the old directory is its own.
    assert_eq!(
        proof["restore"]["roots"],
        json!(["loose.txt", "out"]),
        "{proof}"
    );

    let again = work.run(&[], MAKE);
    passed(&again);
    assert!(
        stderr(&again).contains("stoop: skip "),
        "{}",
        stderr(&again)
    );
    assert_eq!(work.runs(), 1, "{}", stderr(&again));

    fs::remove_dir_all(work.root.join("out")).unwrap();
    fs::remove_file(work.root.join("loose.txt")).unwrap();
    let restored = work.run(&[], MAKE);
    passed(&restored);
    assert!(
        stderr(&restored).contains("; restored "),
        "{}",
        stderr(&restored)
    );
    assert_eq!(work.runs(), 1, "{}", stderr(&restored));
    assert_eq!(fs::read(work.root.join("out/a")).unwrap(), b"one");
    assert_eq!(fs::read(work.root.join("out/sub/b")).unwrap(), b"two");
    assert_eq!(fs::read(work.root.join("loose.txt")).unwrap(), b"three");
}

#[test]
fn a_directory_built_aside_and_renamed_into_place_is_kept_and_restored() {
    // Cargo builds its target directory beside its name and renames it in, so the directory is
    // never made at the name it ends up with.
    let work = Workspace::new();
    let script = "mkdir build-tmp; printf one > build-tmp/a; mv build-tmp build";
    let first = work.run(&[], script);
    passed(&first);
    assert!(
        stderr(&first).contains("stoop: stored "),
        "{}",
        stderr(&first)
    );
    assert_eq!(work.proof()["restore"]["roots"], json!(["build"]));

    fs::remove_dir_all(work.root.join("build")).unwrap();
    let restored = work.run(&[], script);
    passed(&restored);
    assert!(
        stderr(&restored).contains("; restored "),
        "{}",
        stderr(&restored)
    );
    assert_eq!(work.runs(), 1, "{}", stderr(&restored));
    assert_eq!(fs::read(work.root.join("build/a")).unwrap(), b"one");
}

#[test]
fn a_file_the_run_only_changed_is_not_a_root() {
    let work = Workspace::new();
    fs::write(work.root.join("config.json"), "before").unwrap();
    let output = work.run(
        &[],
        "printf after > config.json; mkdir out; printf a > out/a",
    );
    passed(&output);
    // A fresh checkout holds the old config.json, and a restore never replaces what is in place.
    assert_eq!(work.proof()["restore"]["roots"], json!(["out"]));
}

#[test]
fn a_run_that_created_nothing_stores_nothing() {
    let work = Workspace::new();
    fs::write(work.root.join("config.json"), "before").unwrap();
    let output = work.run(&[], "printf after > config.json");
    passed(&output);
    assert!(
        !stderr(&output).contains("stoop: stored "),
        "{}",
        stderr(&output)
    );
    assert!(work.proof().get("restore").is_none());
    assert_eq!(work.stored_objects(), 0);
}

#[test]
fn the_flag_and_the_variable_turn_it_off() {
    for how in ["flag", "variable", "empty variable stays on"] {
        let work = Workspace::new();
        let mut command = work.command(
            "run",
            if how == "flag" {
                &["--no-outputs"]
            } else {
                &[]
            },
            MAKE,
        );
        match how {
            "variable" => {
                command.env("STOOP_NO_OUTPUTS", "1");
            }
            "empty variable stays on" => {
                command.env("STOOP_NO_OUTPUTS", "");
            }
            _ => {}
        }
        let output = command.output().unwrap();
        passed(&output);
        if how == "empty variable stays on" {
            // The control: an empty switch is off, so outputs are captured as they are by default.
            assert!(work.proof().get("restore").is_some(), "{how}");
            assert!(work.stored_objects() > 0, "{how}");
        } else {
            assert!(
                !stderr(&output).contains("stoop: stored "),
                "{how}: {}",
                stderr(&output)
            );
            assert!(work.proof().get("restore").is_none(), "{how}");
            assert_eq!(work.stored_objects(), 0, "{how}");
        }
    }
}

#[test]
fn naming_roots_stays_strict_in_both_directions() {
    let work = Workspace::new();
    let declared = work.run(&["--restore", "out"], MAKE);
    passed(&declared);
    let proof = work.proof();
    assert_eq!(proof["restore"]["roots"], json!(["out"]));
    assert!(proof["restore"].get("derived").is_none(), "{proof}");

    // A run that names nothing does not take the proof of a run that named something else.
    fs::remove_dir_all(work.root.join("out")).unwrap();
    let derived = work.run(&[], MAKE);
    passed(&derived);
    assert_eq!(work.runs(), 2, "{}", stderr(&derived));
    assert_eq!(work.proof()["restore"]["derived"], json!(true));

    // And a run that names roots does not take a proof stoop derived for different ones.
    fs::remove_dir_all(work.root.join("out")).unwrap();
    fs::remove_file(work.root.join("loose.txt")).unwrap();
    let named = work.run(&["--restore", "out"], MAKE);
    passed(&named);
    assert_eq!(work.runs(), 3, "{}", stderr(&named));
}

#[test]
fn the_secret_guard_refuses_what_stoop_chose() {
    let work = Workspace::new();
    let output = work.run(&[], "mkdir out; printf a > out/a; printf 'A=1\\n' > .env");
    passed(&output);
    let text = stderr(&output);
    assert!(
        text.contains("not restorable: .env was not captured because it is an environment file"),
        "{text}"
    );
    assert!(text.contains("stoop: recorded "), "{text}");
    assert!(work.proof().get("restore").is_none());
    assert_eq!(work.stored_objects(), 0, "no byte may enter the store");

    // The control: the same run without the file is captured.
    let work = Workspace::new();
    let output = work.run(&[], "mkdir out; printf a > out/a");
    passed(&output);
    assert!(work.proof().get("restore").is_some(), "{}", stderr(&output));
    assert!(work.stored_objects() > 0);
}

#[test]
fn more_separate_outputs_than_the_limit_capture_nothing() {
    let work = Workspace::new();
    fs::create_dir(work.root.join("existing")).unwrap();
    let scatter = "i=0; while [ $i -lt 257 ]; do printf x > existing/f$i; i=$((i+1)); done";
    let output = work.run(&[], scatter);
    passed(&output);
    assert!(
        stderr(&output).contains("not restorable: the run created 257 separate outputs and stoop picks at most 256; name what to keep with --restore"),
        "{}",
        stderr(&output)
    );
    assert!(work.proof().get("restore").is_none());
    assert_eq!(work.stored_objects(), 0);

    // The control: one fewer than the limit is captured.
    let work = Workspace::new();
    fs::create_dir(work.root.join("existing")).unwrap();
    let output = work.run(
        &[],
        "i=0; while [ $i -lt 256 ]; do printf x > existing/f$i; i=$((i+1)); done",
    );
    passed(&output);
    assert!(work.proof().get("restore").is_some(), "{}", stderr(&output));
}

#[test]
fn outputs_over_the_size_limit_are_not_captured_and_the_step_still_records_and_skips() {
    // A sparse file costs no disk, and it is one byte over the 512 MiB stoop captures on its own.
    let over = "mkdir out; dd if=/dev/null of=out/big bs=1 count=0 seek=536870913 2>/dev/null";
    let work = Workspace::new();
    let first = work.run(&[], over);
    passed(&first);
    let text = stderr(&first);
    assert!(
        text.contains("not restorable: the run created more than 512 MiB of outputs"),
        "{text}"
    );
    assert!(text.contains("stoop: recorded "), "{text}");
    assert!(work.proof().get("restore").is_none());
    assert_eq!(
        work.stored_objects(),
        0,
        "no byte may be read into the store"
    );

    // The step is recorded as it was before capture was the default: with its output in place, the
    // next run skips.
    let second = work.run(&[], over);
    passed(&second);
    assert_eq!(work.runs(), 1, "{}", stderr(&second));

    // The control: a file well inside the limit is captured (the exact boundary is a unit test).
    let work = Workspace::new();
    let output = work.run(
        &[],
        "mkdir out; dd if=/dev/null of=out/big bs=1 count=0 seek=1048576 2>/dev/null",
    );
    passed(&output);
    assert!(work.proof().get("restore").is_some(), "{}", stderr(&output));
}

#[test]
fn a_failed_run_captures_nothing() {
    let work = Workspace::new();
    let output = work.run(&[], "mkdir out; printf a > out/a; exit 3");
    assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
    assert!(
        !stderr(&output).contains("stoop: stored "),
        "{}",
        stderr(&output)
    );
    assert_eq!(work.stored_objects(), 0);
}

#[test]
fn a_store_that_cannot_be_used_runs_the_command_without_capturing() {
    let work = Workspace::new();
    // A file where the outputs store directory has to go.
    fs::create_dir_all(work.root.join(".stoop")).unwrap();
    fs::write(work.root.join(".stoop/outputs"), "in the way").unwrap();
    let output = work.run(&[], MAKE);
    passed(&output);
    assert_eq!(work.runs(), 1);
    assert!(
        stderr(&output).contains("not restorable: could not write the outputs store"),
        "{}",
        stderr(&output)
    );
    assert!(work.proof().get("restore").is_none(), "{}", stderr(&output));
}

#[test]
fn mcp_run_does_not_capture_what_the_command_creates() {
    // Where the overlay cannot start (macOS refuses a mount over a folder a process works in,
    // and the server's watchdog does) the run is untraced and captures nothing either way, so
    // the command also checks the variable the server hands its runs.
    let work = Workspace::new();
    let mut server = common::Mcp::spawn(&["--allow-run"], &work.root);
    let result = server.call(
        json!(1),
        "tools/call",
        common::modern(common::tool_call(
            "run",
            json!({"argv": ["sh", "-c", "test \"$STOOP_NO_OUTPUTS\" = 1 && mkdir out && printf a > out/a"]}),
        )),
    );
    assert_eq!(
        common::result(&result)["structuredContent"]["exit_code"],
        0,
        "{result}"
    );
    assert!(work.root.join("out/a").exists());
    assert!(!work.root.join(".stoop/outputs").exists());
    server.finish();
}

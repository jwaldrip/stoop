//! A unit command that never starts leaves no verdict or unit proof.
#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

mod support;
mod units_common;

use std::fs;
use std::process::{Command, Output};
use units_common::*;

const A: &str = "tests/a.t";
const B: &str = "tests/b.t";
const C: &str = "tests/c.t";

// The fit check snapshots the environment without pthread_atfork handlers. The tracer's fork
// runs this handler after that check and adds an environment entry too large for Linux execve.
const EXEC_SHIM: &str = r#"
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char padding[4 * 1024 * 1024 + 1];

static void child(void) {
    const char *gate = getenv("STOOP_TEST_EXEC_GATE");
    const char *wanted = getenv("STOOP_TEST_EXEC_UNIT");
    const char *unit = getenv("STOOP_UNITS");
    char exe[4096];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (!gate || access(gate, F_OK) != 0 || !getenv("UENV_E2BIG") || n <= 0) return;
    exe[n] = 0;
    const char *name = strrchr(exe, '/');
    if (!name || strcmp(name + 1, "stoop") != 0) return;
    if (wanted && *wanted && (!unit || strcmp(wanted, unit) != 0)) return;
    memset(padding, 'x', sizeof(padding) - 1);
    if (setenv("STOOP_TEST_EXEC_PADDING", padding, 1) != 0) _exit(120);
    const char *log = getenv("STOOP_TEST_EXEC_LOG");
    if (log) {
        int fd = open(log, O_WRONLY | O_CREAT | O_APPEND, 0600);
        if (fd >= 0) {
            (void)write(fd, "injected\n", 9);
            close(fd);
        }
    }
}

__attribute__((constructor)) static void install(void) {
    if (pthread_atfork(NULL, NULL, child) != 0) _exit(121);
}
"#;

struct Fixture {
    suite: Suite,
    library: String,
    gate: String,
    log: String,
    target: String,
    exit_gate: String,
}

impl Fixture {
    fn new(target: &str) -> Self {
        let suite = Suite::new();
        suite.write(".stoopignore", ".stoop.toml\n.stoopignore\n");
        suite.config(&format!(
            "[[units.suite]]\nid = 'tests'\nmatch = ['./t', '{HOOK}']\nunit_env = {{ UENV_E2BIG = '1' }}\n"
        ));
        let runner = include_str!("fixtures/hook/t");
        assert_eq!(
            runner
                .matches("note \"units_set=${STOOP_UNITS+1}\"\n")
                .count(),
            1
        );
        suite.executable(
            "t",
            &runner.replace(
                "note \"units_set=${STOOP_UNITS+1}\"\n",
                "note \"units_set=${STOOP_UNITS+1}\"\nif [ -e \"$STOOP_TEST_EXIT_GATE\" ] && [ \"$#\" -gt 0 ]; then exit 127; fi\n",
            ),
        );
        let source = suite.outside.join("exec-shim.c");
        let library = suite.outside.join("exec-shim.so");
        fs::write(&source, EXEC_SHIM).unwrap();
        let built = spawning(|| {
            Command::new("cc")
                .args(["-shared", "-fPIC", "-pthread", "-o"])
                .arg(&library)
                .arg(&source)
                .output()
        })
        .unwrap();
        assert!(built.status.success(), "{}", text(&built.stderr));
        Self {
            gate: suite.outside.join("exec-gate").to_str().unwrap().to_owned(),
            log: suite.outside.join("exec-log").to_str().unwrap().to_owned(),
            exit_gate: suite.outside.join("exit-gate").to_str().unwrap().to_owned(),
            library: library.to_str().unwrap().to_owned(),
            target: target.to_owned(),
            suite,
        }
    }

    fn env(&self, split: bool, group: bool) -> Vec<(&str, &str)> {
        let mut env = vec![
            ("LD_PRELOAD", self.library.as_str()),
            ("STOOP_TEST_EXEC_GATE", self.gate.as_str()),
            ("STOOP_TEST_EXEC_LOG", self.log.as_str()),
            ("STOOP_TEST_EXEC_UNIT", self.target.as_str()),
            ("STOOP_TEST_EXIT_GATE", self.exit_gate.as_str()),
        ];
        if split {
            env.push(("STOOP_SPLIT", "1"));
        }
        if group {
            env.push(("STOOP_SPLIT_GROUP", "1"));
        }
        env
    }

    fn arm(&self) {
        fs::write(&self.gate, "on").unwrap();
    }

    fn injections(&self) -> usize {
        fs::read_to_string(&self.log)
            .unwrap_or_default()
            .lines()
            .count()
    }
}

fn launched(s: &Suite) -> Vec<String> {
    s.launches()
        .iter()
        .map(|launch| launch.args.join(" "))
        .collect()
}

fn unit_proofs(s: &Suite) -> usize {
    s.bundle().unwrap()["units"].as_object().map_or(0, |units| {
        units
            .values()
            .map(|versions| versions.as_array().map_or(0, Vec::len))
            .sum()
    })
}

fn warm(s: &Suite, env: &[(&str, &str)]) {
    let out = s.hook(env);
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    assert_eq!(launched(s), ["", A, B, C], "{}", text(&out.stderr));
    assert_eq!(s.bundle().unwrap()["state"]["status"], "ready");
    s.clear_log();
}

fn not_launched(out: &Output, name: &str) {
    let stderr = text(&out.stderr);
    let line = format!("stoop: not launched for {name}: its command could not be started");
    assert_eq!(
        stderr.lines().filter(|actual| *actual == line).count(),
        1,
        "{stderr}"
    );
    assert!(!stderr.contains("not traced"), "{stderr}");
}

#[test]
fn a_subset_launch_that_never_started_has_no_verdict() {
    let f = Fixture::new("");
    let s = &f.suite;
    let env = f.env(true, false);
    warm(s, &env);
    let before = s.bundle().unwrap();
    s.write(B, "src/shared.src\n\n");
    f.arm();
    let out = s.hook(&env);
    let stderr = text(&out.stderr);
    assert_eq!(code(&out), 125, "{stderr}");
    assert_eq!(launched(s), Vec::<String>::new(), "{stderr}");
    not_launched(&out, B);
    assert_eq!(f.injections(), 1, "{stderr}");
    let after = s.bundle().unwrap();
    assert_eq!(after["units"][B], before["units"][B], "{stderr}");
    assert_eq!(after["state"]["status"], "ready", "{stderr}");
    fs::remove_file(&f.gate).unwrap();
    let retry = s.hook(&env);
    assert_eq!(code(&retry), 0, "{}", text(&retry.stderr));
    assert!(!s.launches().is_empty(), "{}", text(&retry.stderr));
}

#[test]
fn completion_does_not_blame_a_unit_whose_launch_never_started() {
    let f = Fixture::new("");
    let s = &f.suite;
    let env = f.env(true, false);
    f.arm();
    let out = s.hook(&env);
    let stderr = text(&out.stderr);
    assert_eq!(code(&out), 0, "{stderr}");
    assert_eq!(launched(s), [""], "{stderr}");
    assert_eq!(f.injections(), 3, "{stderr}");
    assert_eq!(s.bundle().unwrap()["state"]["status"], "ready", "{stderr}");
    assert_eq!(unit_proofs(s), 0, "{stderr}");
    assert!(
        !stderr.contains("failed alone while the full command passed"),
        "{stderr}"
    );
    for unit in [A, B, C] {
        not_launched(&out, unit);
    }
}

#[test]
fn an_attribution_pass_launch_that_never_started_has_no_verdict() {
    let f = Fixture::new("");
    let s = &f.suite;
    let env = f.env(false, false);
    let first = s.hook(&env);
    assert_eq!(code(&first), 0, "{}", text(&first.stderr));
    assert_eq!(unit_proofs(s), 0, "{}", text(&first.stderr));
    s.write("src/shared.src", "changed\n");
    s.clear_log();
    f.arm();
    let out = s.hook(&env);
    let stderr = text(&out.stderr);
    assert_eq!(code(&out), 125, "{stderr}");
    assert!(
        stderr.contains("stoop: attribution pass: 3 units, one launch each"),
        "{stderr}"
    );
    assert!(s.launches().is_empty(), "{stderr}");
    assert_eq!(f.injections(), 3, "{stderr}");
    assert_eq!(unit_proofs(s), 0, "{stderr}");
    assert_eq!(s.bundle().unwrap()["state"]["status"], "ready", "{stderr}");
    for unit in [A, B, C] {
        not_launched(&out, unit);
    }
}

#[test]
fn a_grouped_launch_that_never_started_has_no_verdict() {
    let f = Fixture::new("");
    let s = &f.suite;
    let env = f.env(true, true);
    warm(s, &env);
    let before = s.bundle().unwrap();
    s.write("src/shared.src", "changed\n");
    f.arm();
    let out = s.hook(&env);
    let stderr = text(&out.stderr);
    assert_eq!(code(&out), 125, "{stderr}");
    not_launched(&out, "tests/a.t (+1 more)");
    assert!(s.launches().is_empty(), "{stderr}");
    assert_eq!(f.injections(), 1, "{stderr}");
    let after = s.bundle().unwrap();
    assert_eq!(after["units"][A], before["units"][A], "{stderr}");
    assert_eq!(after["units"][B], before["units"][B], "{stderr}");
    assert_eq!(after["state"]["status"], "ready", "{stderr}");
}

#[test]
fn a_failing_launch_status_wins_over_a_launch_that_never_started() {
    let f = Fixture::new(A);
    let s = &f.suite;
    let mut env = f.env(true, false);
    env.extend([("T_IF", f.gate.as_str()), ("T_FAIL_ALONE", B)]);
    warm(s, &env);
    s.write("src/shared.src", "changed\n");
    f.arm();
    let out = s.hook(&env);
    let stderr = text(&out.stderr);
    assert_eq!(code(&out), 1, "{stderr}");
    not_launched(&out, A);
    assert_eq!(launched(s), [B], "{stderr}");
    assert_eq!(f.injections(), 1, "{stderr}");
    assert_eq!(s.bundle().unwrap()["state"]["status"], "ready", "{stderr}");
}

#[test]
fn a_launch_that_started_and_exited_127_keeps_its_status() {
    let f = Fixture::new("");
    let s = &f.suite;
    let env = f.env(true, false);
    warm(s, &env);
    s.write(B, "src/shared.src\n\n");
    fs::write(&f.exit_gate, "on").unwrap();
    let out = s.hook(&env);
    let stderr = text(&out.stderr);
    assert_eq!(code(&out), 127, "{stderr}");
    assert_eq!(launched(s), [B], "{stderr}");
    assert_eq!(f.injections(), 0, "{stderr}");
    assert!(!stderr.contains("not launched for"), "{stderr}");
    assert_eq!(s.bundle().unwrap()["state"]["status"], "ready", "{stderr}");
}

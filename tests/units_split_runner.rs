//! Seeded models of a hooked suite whose changes include renames, re-added units and runner-only tests (issue #84, W7-3).
//! Each step applies one or more operations, then runs the subject (`STOOP_SPLIT=1`) and the runner run directly, and
//! their verdicts must agree. Runner-only tests (`tests/*.u`) are named by no hook, so the full command runs them and
//! no unit does. The first changed run of a suite with no unit proof is checked too: nothing exempts it.
//! These tests drive the stoop binary and the fake runner under the tracer, so they run on Linux x86-64 and arm64
//! only, as `units_split.rs` does.
#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod support;
mod units_common;

use std::fs::{self, OpenOptions};
use std::process::Output;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, UNIX_EPOCH};
use units_common::*;

/// The switch that turns the engine on (spec 3.1).
const SPLIT: (&str, &str) = ("STOOP_SPLIT", "1");

fn stderr(out: &Output) -> String {
    text(&out.stderr)
}

// The model exercises content changes, not timestamp-keyed caches. Each
// generated file state gets a distinct whole-second mtime on every runner.
static MODEL_MTIME: AtomicU64 = AtomicU64::new(1_600_000_000);

fn model_stamp(s: &Suite, path: &str) {
    let time = UNIX_EPOCH + Duration::from_secs(MODEL_MTIME.fetch_add(1, Ordering::Relaxed));
    OpenOptions::new()
        .write(true)
        .open(s.path(path))
        .unwrap()
        .set_modified(time)
        .unwrap();
}

fn model_write(s: &Suite, path: &str, body: &str) {
    s.write(path, body);
    model_stamp(s, path);
}

fn model_executable(s: &Suite, path: &str, body: &str) {
    s.executable(path, body);
    model_stamp(s, path);
}

/// The model runner supports stat-only reads and a full-command policy that requires or rejects a unit path.
fn stat_runner() -> String {
    let fixture = include_str!("fixtures/hook/t");
    let anchor = "cat \"$ROOT/$line\"";
    let full = "\tset -f\n";
    assert_eq!(fixture.matches(anchor).count(), 1);
    assert_eq!(fixture.matches(full).count(), 1);
    fixture
        .replace(
            anchor,
            "case $line in\nstat:*) test -e \"$ROOT/${line#stat:}\" ;;\n*) cat \"$ROOT/$line\" ;;\nesac",
        )
        .replace(
            full,
            "\tif IFS= read -r policy < \"$ROOT/policy.src\"; then\n\t\tcase $policy in\n\t\trequire:*) [ -f \"$ROOT/${policy#require:}\" ] || STATUS=1 ;;\n\t\treject:*) [ ! -f \"$ROOT/${policy#reject:}\" ] || STATUS=1 ;;\n\t\tesac\n\tfi\n\tset -f\n",
        )
}

/// The pinned hook under `env`, with the engine on.
fn split(s: &Suite, env: &[(&str, &str)]) -> Output {
    let mut all = vec![SPLIT];
    all.extend_from_slice(env);
    s.hook(&all)
}

/// The argument words of each launch since the log was cleared.
fn launched(s: &Suite) -> Vec<String> {
    s.launches()
        .iter()
        .map(|launch| launch.args.join(" "))
        .collect()
}

fn count_from_env(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

/// A small deterministic generator, so that a failing seed reproduces.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn draw(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        (self.draw() % n.max(1) as u64) as usize
    }
}

#[derive(Clone, Debug)]
enum Op {
    /// A unit or runner-only test's flag becomes `fail`, `ok`, or is removed.
    Flag(String, &'static str),
    /// A source file's content changes.
    Source(usize),
    /// A unit's listed sources are rewritten.
    Rewrite(String),
    /// A new unit.
    Add(String),
    /// A deleted unit's name comes back.
    Readd(String),
    Delete(String),
    /// A unit is renamed, with its flag.
    Rename(String, String),
    AddRunnerOnly(String),
    DeleteRunnerOnly(String),
    /// The setup file, which every unit reads.
    Setup,
    /// A unit's first listed source is stat-read instead of read (PR 86 review round 3): its line gains `stat:`.
    StatLine(String),
    /// A source file is removed, and each unit that lists it stops listing it in the same step (PR 86 review round 3).
    DropSource(usize),
    SelfFail(String),
    SelfPass(String),
    Require(String),
    RejectNew,
    AddRejected,
    ClearPolicy,
    ListedDirectory(usize),
    Noop,
}

struct World {
    units: Vec<String>,
    deleted: Vec<String>,
    runner_only: Vec<String>,
    next: usize,
    revision: usize,
}

/// One to three distinct sources, one per line.
fn sources_line(rng: &mut Rng) -> String {
    let count = 1 + rng.below(3);
    let mut picked: Vec<usize> = Vec::new();
    while picked.len() < count {
        let source = rng.below(4);
        if !picked.contains(&source) {
            picked.push(source);
        }
    }
    let mut body: String = picked.iter().map(|n| format!("src/s{n}\n")).collect();
    body.push_str("policy.src\n");
    body
}

/// The flag file that the fake runner reads for a test: the same path with `.flag` in place of its extension.
fn flag_of(path: &str) -> String {
    format!("{}.flag", path.rsplit_once('.').unwrap().0)
}

impl World {
    fn start(s: &Suite, rng: &mut Rng) -> World {
        for unit in ["tests/a.t", "tests/b.t", "tests/c.t"] {
            s.remove(unit);
        }
        s.remove("e2e/x.u");
        model_write(s, "policy.src", "none\n");
        for n in 0..4 {
            model_write(s, &format!("src/s{n}"), "source\n");
        }
        let mut world = World {
            units: Vec::new(),
            deleted: Vec::new(),
            runner_only: Vec::new(),
            next: 0,
            revision: 0,
        };
        for _ in 0..6 {
            let name = world.fresh("t");
            model_write(s, &name, &sources_line(rng));
            world.units.push(name);
        }
        world.units.sort();
        world
    }

    fn fresh(&mut self, ext: &str) -> String {
        let name = format!("tests/m{}.{ext}", self.next);
        self.next += 1;
        name
    }

    fn pick(&mut self, rng: &mut Rng, runner_only: bool) -> Op {
        let units = self.units.len();
        let choice = rng.below(25);
        match choice {
            0..=2 => {
                let kind = ["fail", "ok", "removed"][choice];
                let pool: Vec<String> = self
                    .units
                    .iter()
                    .chain(&self.runner_only)
                    .cloned()
                    .collect();
                Op::Flag(pool[rng.below(pool.len())].clone(), kind)
            }
            3 | 4 => Op::Source(rng.below(4)),
            5 => Op::Rewrite(self.units[rng.below(units)].clone()),
            6 if units < 9 => Op::Add(self.fresh("t")),
            7 if units > 2 => Op::Delete(self.units[rng.below(units)].clone()),
            8 if !self.deleted.is_empty() && units < 9 => {
                Op::Readd(self.deleted[rng.below(self.deleted.len())].clone())
            }
            9 | 10 => {
                let from = self.units[rng.below(units)].clone();
                Op::Rename(from, self.fresh("t"))
            }
            11 => Op::Setup,
            12 if units > 0 => Op::StatLine(self.units[rng.below(units)].clone()),
            13 => Op::DropSource(rng.below(4)),
            14 | 15 if runner_only && self.runner_only.len() < 3 => {
                Op::AddRunnerOnly(self.fresh("u"))
            }
            16 if runner_only && !self.runner_only.is_empty() => {
                Op::DeleteRunnerOnly(self.runner_only[rng.below(self.runner_only.len())].clone())
            }
            17 => Op::SelfFail(self.units[rng.below(units)].clone()),
            18 => Op::SelfPass(self.units[rng.below(units)].clone()),
            19 => Op::Require(self.units[rng.below(units)].clone()),
            20 if !self.units.iter().any(|unit| unit == "tests/policy.t") => Op::RejectNew,
            21 if units < 9 && !self.units.iter().any(|unit| unit == "tests/policy.t") => {
                Op::AddRejected
            }
            22 => Op::ClearPolicy,
            23 => Op::ListedDirectory(rng.below(4)),
            _ => Op::Noop,
        }
    }

    fn apply(&mut self, s: &Suite, rng: &mut Rng, op: &Op) {
        match op {
            Op::Flag(path, kind) => {
                let flag = flag_of(path);
                match *kind {
                    "fail" => model_write(s, &flag, "fail\n"),
                    "ok" => model_write(s, &flag, "ok\n"),
                    _ => {
                        if s.path(&flag).exists() {
                            s.remove(&flag);
                        }
                    }
                }
            }
            Op::Source(n) => {
                self.revision += 1;
                model_write(
                    s,
                    &format!("src/s{n}"),
                    &format!("revision {}\n", self.revision),
                );
            }
            Op::Rewrite(path) => model_write(s, path, &sources_line(rng)),
            Op::Add(path) | Op::Readd(path) => {
                model_write(s, path, &sources_line(rng));
                self.deleted.retain(|gone| gone != path);
                self.units.push(path.clone());
                self.units.sort();
            }
            Op::Delete(path) => {
                s.remove(path);
                self.units.retain(|unit| unit != path);
                self.deleted.push(path.clone());
            }
            Op::Rename(from, to) => {
                fs::rename(s.path(from), s.path(to)).unwrap();
                if s.path(&flag_of(from)).exists() {
                    fs::rename(s.path(&flag_of(from)), s.path(&flag_of(to))).unwrap();
                }
                self.units.retain(|unit| unit != from);
                self.deleted.push(from.clone());
                self.units.push(to.clone());
                self.units.sort();
            }
            Op::AddRunnerOnly(path) => {
                model_write(s, path, &sources_line(rng));
                self.runner_only.push(path.clone());
            }
            Op::DeleteRunnerOnly(path) => {
                s.remove(path);
                if s.path(&flag_of(path)).exists() {
                    s.remove(&flag_of(path));
                }
                self.runner_only.retain(|other| other != path);
            }
            Op::Setup => {
                self.revision += 1;
                model_write(s, "setup.src", &format!("setup {}\n", self.revision));
            }
            Op::StatLine(path) => {
                let body = fs::read_to_string(s.path(path)).unwrap_or_default();
                let stated: String = body
                    .lines()
                    .enumerate()
                    .map(|(index, line)| {
                        if index == 0 && !line.starts_with("stat:") {
                            format!("stat:{line}\n")
                        } else {
                            format!("{line}\n")
                        }
                    })
                    .collect();
                model_write(s, path, &stated);
            }
            Op::DropSource(n) => {
                let source = format!("src/s{n}");
                for unit in &self.units {
                    let body = fs::read_to_string(s.path(unit)).unwrap_or_default();
                    if body.lines().any(|line| line == source) {
                        let kept: String = body
                            .lines()
                            .filter(|line| *line != source)
                            .map(|line| format!("{line}\n"))
                            .collect();
                        model_write(s, unit, &kept);
                    }
                }
                if s.path(&source).exists() {
                    s.remove(&source);
                }
            }
            Op::SelfFail(path) | Op::SelfPass(path) => {
                let text = fs::read_to_string(s.path(path)).unwrap();
                let mut body: String = text
                    .lines()
                    .filter(|line| *line != "fail")
                    .map(|line| format!("{line}\n"))
                    .collect();
                if matches!(op, Op::SelfFail(_)) {
                    body.push_str("fail\n");
                }
                model_write(s, path, &body);
            }
            Op::Require(path) => model_write(s, "policy.src", &format!("require:{path}\n")),
            Op::RejectNew => model_write(s, "policy.src", "reject:tests/policy.t\n"),
            Op::AddRejected => {
                let path = "tests/policy.t".to_owned();
                model_write(s, &path, &sources_line(rng));
                self.deleted.retain(|gone| gone != &path);
                self.units.push(path);
                self.units.sort();
            }
            Op::ClearPolicy => model_write(s, "policy.src", "none\n"),
            Op::ListedDirectory(kind) => {
                listed_policy_replace(s, *kind);
                if *kind == 2 {
                    model_stamp(s, "policy-r6/zone");
                }
            }
            Op::Noop => {}
        }
    }
}

/// The sources that each unit lists, one per line, for the units whose files exist now. The model reads them before and
/// after each step, so its own history shows which unit stopped reading a path (PR 86 review round 2).
fn listings(
    s: &Suite,
    units: &[String],
) -> std::collections::BTreeMap<String, std::collections::BTreeSet<String>> {
    units
        .iter()
        .filter_map(|unit| {
            let text = std::fs::read_to_string(s.path(unit)).ok()?;
            let lines: std::collections::BTreeSet<String> = text
                .lines()
                .filter(|line| !line.is_empty())
                .map(str::to_owned)
                .collect();
            Some((unit.clone(), lines))
        })
        .collect()
}
#[derive(Default)]
struct RunnerTally {
    no_verdict: usize,
    no_verdict_failing: usize,
    no_verdict_no_reader: usize,
    full_runs: usize,
    group: ModelGroupTally,
}

/// Runs one seeded sequence. Every step's subject verdict must equal the runner's, and its status is never 2. A status of
/// 125 requires the exact changed-path line and no content reader with a passing oracle, or a named dependency of a
/// failing runner-only test. Passing-oracle refusals also need a just-dropped read or a recorded whole input.
fn run_world(
    seed: u64,
    steps: usize,
    runner_only: bool,
    tally: &mut RunnerTally,
) -> Result<(), String> {
    let s = Suite::new();
    let mut rng = Rng::new(seed);
    let mut world = World::start(&s, &mut rng);
    listed_policy_setup(&s);
    model_executable(&s, "t", &listed_policy_runner(&stat_runner()));
    let env: Vec<(&str, &str)> = if runner_only {
        vec![("T_U", "1")]
    } else {
        Vec::new()
    };
    let grouped = model_group_enabled();
    let subject_env = model_subject_env(&env, grouped);
    let cold = split(&s, &subject_env);
    if grouped {
        tally.group.record(&s, &launched(&s));
    }
    if code(&cold) != 0 {
        return Err(format!(
            "seed {seed}: the cold run failed: {}",
            stderr(&cold)
        ));
    }
    let mut log: Vec<String> = Vec::new();
    let model = if runner_only { "E2" } else { "E1" };
    let mut no_verdicts = 0usize;
    let mut failing_refusals = 0usize;
    let mut no_reader_refusals = 0usize;
    let mut whole_inputs = ModelWholeInputs::default();
    whole_inputs.record(&s, &world.units, &world.runner_only);
    // An unchanged retry after a no-verdict (PR 86 review round 3): half the time, the step after a 125 applies nothing.
    let mut last_125 = false;
    for step in 1..=steps {
        let before = listings(&s, &world.units);
        let forced_noop = last_125 && rng.below(2) == 0;
        let count = if forced_noop { 1 } else { 1 + rng.below(3) };
        let mut ops = Vec::new();
        for _ in 0..count {
            let op = if forced_noop {
                Op::Noop
            } else {
                world.pick(&mut rng, runner_only)
            };
            world.apply(&s, &mut rng, &op);
            ops.push(op);
        }
        log.push(format!("step {step}: {ops:?}"));
        s.clear_log();
        let subject = split(&s, &subject_env);
        let launches = launched(&s);
        if launches.iter().any(String::is_empty) {
            tally.full_runs += 1;
        }
        if grouped {
            tally.group.record(&s, &launches);
        }
        let launched_units = model_launch_units(&launches, grouped);
        s.clear_log();
        let oracle = s.direct(&s.root, &[], &env);
        let failed = oracle_failed_tests(&s);
        let report = |why: &str| {
            format!(
                "{why}\nseed {seed}, step {step}\noperations:\n  {}\nsubject exit {}, oracle exit {}, oracle failed {failed:?}, launches {launches:?}\nsubject stderr:\n{}",
                log.join("\n  "),
                code(&subject),
                code(&oracle),
                stderr(&subject)
            )
        };
        let subject_code = code(&subject);
        let after = listings(&s, &world.units);
        if subject_code == 0 && launches.iter().any(String::is_empty) {
            whole_inputs.record(&s, &world.units, &world.runner_only);
        }
        let noop = ops.iter().all(|op| matches!(op, Op::Noop));
        if false_pass_after_125(last_125, noop, subject_code, code(&oracle)) {
            return Err(report(
                "WRONG VERDICT: an unchanged retry after exit 125 passed",
            ));
        }
        last_125 = subject_code == 125;
        if subject_code == 2 {
            return Err(report("a status of 2"));
        }
        if subject_code == 125 {
            // The designed no-verdict (PR 86 review round 2): an affected unit stopped reading a changed source, and no
            // new proof reads it. The line must be exact, and this step's own listings must show that stop.
            let Some(path) = no_verdict_changed(&subject) else {
                return Err(report("a status of 125 without the no-verdict line"));
            };
            let stopped = world.units.iter().any(|unit| {
                launched_units.contains(unit)
                    && before
                        .get(unit)
                        .zip(after.get(unit))
                        .is_some_and(|(old, new)| content_read_dropped(old, new, &path))
            });
            let failing_oracle =
                code(&oracle) != 0 && failing_runner_depends_on(&failed, &world.runner_only, &path);
            let no_reader = code(&oracle) == 0 && no_content_reader(&s, &after, &path);
            if failing_oracle {
                failing_refusals += 1;
                tally.no_verdict_failing += 1;
                if failing_refusals * 3 > steps {
                    return Err(report("too many refusals on a failing oracle"));
                }
                println!(
                    "REFUSAL ON FAILING ORACLE ({model}): seed {seed}, step {step}, {path}, failed {failed:?}"
                );
            } else if no_reader && stopped {
                println!("NO VERDICT ACCEPTED ({model}): seed {seed}, step {step}, {path}");
            } else if no_reader && whole_inputs.contains(&s, &path) {
                no_reader_refusals += 1;
                tally.no_verdict_no_reader += 1;
                if no_reader_refusals * 3 > steps {
                    return Err(report("too many no-content-reader refusals"));
                }
                println!("NO CONTENT READER REFUSAL ({model}): seed {seed}, step {step}, {path}");
            } else {
                return Err(report(&format!("unaccepted 125 for {path}")));
            }
            no_verdicts += 1;
            tally.no_verdict += 1;
            if no_verdicts * 3 > steps {
                return Err(report("too many no-verdicts in one sequence"));
            }
        } else if (subject_code == 0) != (code(&oracle) == 0) {
            return Err(report("WRONG VERDICT"));
        }
        if let Some(bad) = launched_units
            .iter()
            .find(|launch| !launch.is_empty() && !world.units.contains(launch))
        {
            return Err(report(&format!("a launch named {bad}, not a roster unit")));
        }
    }
    Ok(())
}

/// Seeds come from `STOOP_RUNNER_FIRST` (1 by default) for `STOOP_RUNNER_SEEDS` (4 by default), and steps from
/// `STOOP_RUNNER_STEPS` (30). Every failing seed is reported, and the first one is shown in full.
fn check_range(runner_only: bool) {
    let first = count_from_env("STOOP_RUNNER_FIRST", 1) as u64;
    let seeds = count_from_env("STOOP_RUNNER_SEEDS", 4) as u64;
    let steps = count_from_env("STOOP_RUNNER_STEPS", 30);
    let mut failures = Vec::new();
    let mut tally = RunnerTally::default();
    for seed in first..first + seeds {
        if let Err(why) = run_world(seed, steps, runner_only, &mut tally) {
            failures.push(why);
        }
    }
    let model = if runner_only { "E2" } else { "E1" };
    let group_summary = tally.group.summary(model_group_enabled());
    println!(
        "{model} sweep: seeds {first}..{}: {} accepted no-verdicts ({} on failing oracle, {} with no content reader), {} failing seeds{group_summary}",
        first + seeds - 1,
        tally.no_verdict,
        tally.no_verdict_failing,
        tally.no_verdict_no_reader,
        failures.len()
    );
    assert!(
        failures.is_empty(),
        "{} failing seeds; first:\n{}",
        failures.len(),
        failures.first().cloned().unwrap_or_default()
    );
}

/// The renames and re-added units, with the default hook (no runner-only tests).
#[test]
fn model_readds_and_renames_give_the_full_runs_verdict() {
    check_range(false);
}

/// The same operations with runner-only tests that the hook does not name, which the full command runs under `T_U=1`.
#[test]
fn model_runner_only_tests_give_the_full_runs_verdict() {
    check_range(true);
}

/// The two seeds of the PR 82 reviewer's model whose first changed runs gave the wrong verdict before the fix: seed 2059
/// at step 30 and seed 2091 at step 14 (issue #84). The default range does not reach them, so they run by name.
#[test]
fn model_seeds_that_found_issue_84_agree_with_the_runner() {
    for seed in [2059, 2091] {
        if let Err(why) = run_world(seed, 30, true, &mut RunnerTally::default()) {
            panic!("{why}");
        }
    }
}

#[test]
fn model_appeared_inputs_take_a_safe_full_run() {
    for seed in [10069, 14015] {
        let mut tally = RunnerTally::default();
        if let Err(why) = run_world(seed, 8, false, &mut tally) {
            panic!("{why}");
        }
        assert!(tally.full_runs > 0, "seed {seed}");
    }
}

#[test]
fn no_content_reader_rejects_content_lines_and_implicit_reads() {
    let s = Suite::new();
    let unit = "tests/a.t".to_owned();
    let units = vec![unit.clone()];
    s.write("src/s3", "source\n");
    s.write(&unit, "stat:src/s3\n");
    let stat = listings(&s, &units);
    assert!(no_content_reader(&s, &stat, "src/s3"));
    assert!(!no_content_reader(&s, &stat, &unit));
    assert!(!no_content_reader(&s, &stat, "setup.src"));
    s.write(&unit, "src/s3\n");
    assert!(!no_content_reader(&s, &listings(&s, &units), "src/s3"));
    s.write(&unit, "unit-only:src/s3\n");
    assert!(!no_content_reader(&s, &listings(&s, &units), "src/s3"));
    s.write(&unit, "stat:src/s3\n");
    s.write("tests/a.flag", "ok\n");
    assert!(!no_content_reader(
        &s,
        &listings(&s, &units),
        "tests/a.flag"
    ));
}

#[test]
fn model_whole_inputs_require_a_recorded_read_from_the_latest_full_run() {
    let s = Suite::new();
    s.write("policy.src", "none\n");
    s.write("src/s3", "source\n");
    s.write("tests/a.t", "stat:src/s3\n");
    s.executable("t", &stat_runner());
    let units: Vec<String> = ["tests/a.t", "tests/b.t", "tests/c.t"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let cold = split(&s, &[]);
    assert_eq!(code(&cold), 0, "{}", stderr(&cold));
    let mut whole = ModelWholeInputs::default();
    whole.record(&s, &units, &[]);
    assert!(whole.contains(&s, "src/s3"));
    assert!(!whole.contains(&s, "src/never-read"));

    s.write("tests/a.t", "src/c.src\n");
    let full = split(&s, &[("STOOP_FULL", "1")]);
    assert_eq!(code(&full), 0, "{}", stderr(&full));
    whole.record(&s, &units, &[]);
    assert!(!whole.contains(&s, "src/s3"));
}

#[test]
fn model_whole_inputs_select_the_bundle_proof_instead_of_the_first_stored_proof() {
    let s = Suite::new();
    s.write("policy.src", "none\n");
    s.write("src/s3", "source\n");
    s.write("tests/a.t", "stat:src/s3\n");
    s.executable("t", &stat_runner());
    let units: Vec<String> = ["tests/a.t", "tests/b.t", "tests/c.t"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let cold = split(&s, &[]);
    assert_eq!(code(&cold), 0, "{}", stderr(&cold));

    let proof_files: Vec<_> = std::fs::read_dir(s.path(".stoop/proofs"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(proof_files.len(), 1);
    let proof_file = &proof_files[0];
    let mut stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(proof_file).unwrap()).unwrap();
    let proofs = stored["proofs"].as_array_mut().unwrap();
    assert_eq!(proofs.len(), 1);
    let mut other = proofs[0].clone();
    let inputs = other["inputs"].as_array_mut().unwrap();
    let input = inputs
        .iter()
        .find(|input| input["path"] == "src/s3")
        .unwrap()
        .clone();
    inputs.retain(|input| input["path"] != "src/s3");
    let mut ghost = input;
    ghost["path"] = "src/ghost".into();
    inputs.push(ghost);
    proofs.insert(0, other);
    std::fs::write(proof_file, serde_json::to_vec(&stored).unwrap()).unwrap();

    // The model's current candidates include both paths, but only s3 is in the active proof.
    s.write("tests/a.t", "stat:src/s3\nsrc/ghost\n");
    let mut whole = ModelWholeInputs::default();
    whole.record(&s, &units, &[]);
    assert!(whole.contains(&s, "src/s3"));
    assert!(!whole.contains(&s, "src/ghost"));
}

#[test]
fn bounded_refusal_requires_an_exact_line_and_a_relevant_failure_or_content_drop() {
    use std::collections::BTreeSet;
    use std::os::unix::process::ExitStatusExt;

    let output = |line: &str| Output {
        status: std::process::ExitStatus::from_raw(125 << 8),
        stdout: Vec::new(),
        stderr: line.as_bytes().to_vec(),
    };
    let line = "stoop: this run has no verdict (exit 125): tests/m10.flag changed, and no unit's new proof reads it";
    assert_eq!(
        no_verdict_changed(&output(line)).as_deref(),
        Some("tests/m10.flag")
    );
    for invalid in [
        "stoop: this run has no verdict (exit 125)",
        "stoop: this run has no verdict (exit 125): tests/m10.flag appeared, and no unit's new proof reads it",
        "stoop: this run has no verdict (exit 125): tests/m10.flag changed, and no unit's new proof reads it; extra",
    ] {
        assert_eq!(no_verdict_changed(&output(invalid)), None);
    }

    let failed = vec!["tests/m10.u".to_owned()];
    let runners = failed.clone();
    assert!(failing_runner_depends_on(&failed, &runners, "tests/m10.u"));
    assert!(failing_runner_depends_on(
        &failed,
        &runners,
        "tests/m10.flag"
    ));
    assert!(!failing_runner_depends_on(
        &failed,
        &runners,
        "tests/m11.flag"
    ));
    assert!(!failing_runner_depends_on(&failed, &[], "tests/m10.flag"));

    let path = "tests/m10.flag";
    let content = BTreeSet::from([path.to_owned()]);
    let unit_only = BTreeSet::from([format!("unit-only:{path}")]);
    let stat = BTreeSet::from([format!("stat:{path}")]);
    let empty = BTreeSet::new();
    assert!(content_read_dropped(&content, &stat, path));
    assert!(content_read_dropped(&unit_only, &empty, path));
    assert!(!content_read_dropped(&stat, &empty, path));
    assert!(!content_read_dropped(&stat, &stat, path));
    assert!(!content_read_dropped(&content, &unit_only, path));
    assert!(false_pass_after_125(true, true, 0, 1));
    assert!(!false_pass_after_125(true, true, 1, 1));
    assert!(!false_pass_after_125(true, false, 0, 1));
    assert!(!false_pass_after_125(false, true, 0, 1));
    assert!(!false_pass_after_125(true, true, 0, 0));
}

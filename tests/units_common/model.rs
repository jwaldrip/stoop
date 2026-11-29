//! The seeded M1 operation generator, shared by the verdict and base-comparison tests.
use super::{listed_policy_replace, listed_policy_runner, listed_policy_setup, Suite};
use std::fs::{self, OpenOptions};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, UNIX_EPOCH};

// The model exercises content changes, not timestamp-keyed caches. All copies
// of a generated write get the same, distinct whole-second mtime.
static MODEL_MTIME: AtomicU64 = AtomicU64::new(1_600_000_000);

fn stamp(roots: &[PathBuf], path: &str) {
    let time = UNIX_EPOCH + Duration::from_secs(MODEL_MTIME.fetch_add(1, Ordering::Relaxed));
    for root in roots {
        OpenOptions::new()
            .write(true)
            .open(root.join(path))
            .unwrap()
            .set_modified(time)
            .unwrap();
    }
}

/// A fixture tree, or a pair of trees to mutate in lockstep.
pub trait Tree {
    fn roots(&self) -> &[PathBuf];
    fn write(&self, path: &str, body: &str);
    fn remove(&self, path: &str);
    fn executable(&self, path: &str, body: &str);
    fn exists(&self, path: &str) -> bool;

    fn read(&self, path: &str) -> String {
        fs::read_to_string(self.roots()[0].join(path)).unwrap()
    }

    fn rename(&self, from: &str, to: &str) {
        for root in self.roots() {
            fs::rename(root.join(from), root.join(to)).unwrap();
        }
    }
}

impl Tree for Suite {
    fn roots(&self) -> &[PathBuf] {
        std::slice::from_ref(&self.root)
    }
    fn write(&self, path: &str, body: &str) {
        Suite::write(self, path, body);
        stamp(self.roots(), path);
    }
    fn remove(&self, path: &str) {
        Suite::remove(self, path);
    }
    fn executable(&self, path: &str, body: &str) {
        Suite::executable(self, path, body);
        stamp(self.roots(), path);
    }
    fn exists(&self, path: &str) -> bool {
        self.path(path).exists()
    }
}

/// A seed names one sequence on every platform.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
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

    pub fn below(&mut self, n: usize) -> usize {
        (self.draw() % n as u64) as usize
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Flag {
    Fail,
    Ok,
    Removed,
}

#[derive(Clone, Copy, Debug)]
pub enum Op {
    Flag(usize, Flag),
    Source(usize),
    Rewrite(usize),
    SelfFail(usize),
    SelfPass(usize),
    Add,
    Delete(usize),
    Rename(usize),
    Readd(usize),
    Runner,
    RunnerDelete(usize),
    Setup,
    Docs,
    ListedDirectory(usize),
    Noop,
}

/// The roster and runner-only tests, with the names removed since the initial state.
pub struct Model {
    units: Vec<usize>,
    next: usize,
    revision: usize,
    deleted: std::collections::BTreeSet<usize>,
    pub runners: Vec<usize>,
    next_runner: usize,
    pub runners_at_full: std::collections::BTreeSet<usize>,
}

impl Model {
    /// Six units, each listing one to three of four sources.
    pub fn start(s: &impl Tree, rng: &mut Rng) -> Model {
        for unit in ["tests/a.t", "tests/b.t", "tests/c.t", "e2e/x.u"] {
            s.remove(unit);
        }
        for source in 0..4 {
            s.write(&format!("src/s{source}"), "source\n");
        }
        let mut model = Model {
            units: Vec::new(),
            next: 0,
            revision: 0,
            deleted: Default::default(),
            runners: Vec::new(),
            next_runner: 0,
            runners_at_full: Default::default(),
        };
        for _ in 0..6 {
            model.add(s, rng);
        }
        s.write("setup.src", "setup\n");
        s.write("docs/readme.md", "docs\n");
        listed_policy_setup(s);
        s.executable(
            "t",
            &listed_policy_runner(include_str!("../fixtures/hook/t")),
        );
        model
    }

    fn add(&mut self, s: &impl Tree, rng: &mut Rng) {
        let id = self.next;
        self.next += 1;
        self.units.push(id);
        self.rewrite(s, rng, id);
    }

    fn rewrite(&self, s: &impl Tree, rng: &mut Rng, id: usize) {
        write_listing(s, rng, &unit_path(id));
    }

    pub fn roster(&self) -> Vec<String> {
        self.units.iter().map(|id| unit_path(*id)).collect()
    }

    pub fn pick(&self, rng: &mut Rng) -> Op {
        let units = self.units.len();
        match rng.below(20) {
            0 => Op::Flag(rng.below(units), Flag::Fail),
            1 => Op::Flag(rng.below(units), Flag::Ok),
            2 => Op::Flag(rng.below(units), Flag::Removed),
            3 | 4 => Op::Source(rng.below(4)),
            5 | 6 => Op::Rewrite(rng.below(units)),
            7 if units < 9 => Op::Add,
            8 if units > 2 => Op::Delete(rng.below(units)),
            9 => Op::Setup,
            10 => Op::Docs,
            11 => Op::Rename(rng.below(units)),
            12 if !self.deleted.is_empty() => {
                let index = rng.below(self.deleted.len());
                Op::Readd(*self.deleted.iter().nth(index).expect("a deleted unit"))
            }
            13 | 14 => Op::Runner,
            15 if !self.runners.is_empty() => Op::RunnerDelete(rng.below(self.runners.len())),
            16 => Op::SelfFail(rng.below(units)),
            17 => Op::SelfPass(rng.below(units)),
            18 => Op::ListedDirectory(rng.below(4)),
            _ => Op::Noop,
        }
    }

    pub fn apply(&mut self, s: &impl Tree, rng: &mut Rng, op: Op) {
        match op {
            Op::Flag(k, flag) => {
                let path = flag_path(self.units[k]);
                match flag {
                    Flag::Fail => s.write(&path, "fail\n"),
                    Flag::Ok => s.write(&path, "ok\n"),
                    Flag::Removed => {
                        if s.exists(&path) {
                            s.remove(&path);
                        }
                    }
                }
            }
            Op::Source(source) => {
                self.revision += 1;
                s.write(
                    &format!("src/s{source}"),
                    &format!("revision {}\n", self.revision),
                );
            }
            Op::Rewrite(k) => {
                let id = self.units[k];
                self.rewrite(s, rng, id);
            }
            Op::Add => self.add(s, rng),
            Op::Delete(k) => {
                let id = self.units.remove(k);
                self.deleted.insert(id);
                s.remove(&unit_path(id));
                if s.exists(&flag_path(id)) {
                    s.remove(&flag_path(id));
                }
            }
            Op::Setup => {
                self.revision += 1;
                s.write("setup.src", &format!("setup {}\n", self.revision));
            }
            Op::Docs => {
                self.revision += 1;
                s.write("docs/readme.md", &format!("docs {}\n", self.revision));
            }
            Op::Rename(k) => {
                let old = self.units[k];
                let new = self.next;
                self.next += 1;
                self.units[k] = new;
                self.deleted.insert(old);
                s.rename(&unit_path(old), &unit_path(new));
                if s.exists(&flag_path(old)) {
                    s.rename(&flag_path(old), &flag_path(new));
                }
            }
            Op::Readd(id) => {
                self.deleted.remove(&id);
                self.units.push(id);
                self.rewrite(s, rng, id);
            }
            Op::Runner => {
                let id = self.next_runner;
                self.next_runner += 1;
                self.runners.push(id);
                write_listing(s, rng, &runner_path(id));
            }
            Op::RunnerDelete(k) => {
                let id = self.runners.remove(k);
                s.remove(&runner_path(id));
            }
            Op::SelfFail(k) | Op::SelfPass(k) => {
                let path = unit_path(self.units[k]);
                let text = s.read(&path);
                let mut body: String = text
                    .lines()
                    .filter(|line| *line != "fail")
                    .map(|line| format!("{line}\n"))
                    .collect();
                if matches!(op, Op::SelfFail(_)) {
                    body.push_str("fail\n");
                }
                s.write(&path, &body);
            }
            Op::ListedDirectory(kind) => listed_policy_replace(s, kind),
            Op::Noop => {}
        }
    }
}

fn unit_path(id: usize) -> String {
    format!("tests/m{id}.t")
}

fn flag_path(id: usize) -> String {
    format!("tests/m{id}.flag")
}

pub fn runner_path(id: usize) -> String {
    format!("tests/r{id}.u")
}

fn write_listing(s: &impl Tree, rng: &mut Rng, rel: &str) {
    let count = 1 + rng.below(3);
    let mut sources: Vec<usize> = Vec::new();
    while sources.len() < count {
        let source = rng.below(4);
        if !sources.contains(&source) {
            sources.push(source);
        }
    }
    let body: String = sources
        .iter()
        .map(|source| format!("src/s{source}\n"))
        .collect();
    s.write(rel, &body);
}

//! The decision engine (spec 3.9 and 3.10). With `STOOP_SPLIT` on, a changed run of a hooked suite decides from the unit
//! proofs in its bundle which units are affected. A run with none skips (E16). A run whose affected units are the whole
//! roster is an attribution pass that keeps versions (E17), and any other affected set is a subset, one launch per unit
//! (E18). Both run under the suite lock, which decides again before it launches (`subset`). Every other decision takes
//! the full command, which is the switch-off path, with the reason the spec gives. Explain takes the same decision
//! without the suite lock and prints the same lines (spec 3.12). Nothing here writes, except `settle` and `disagree`,
//! which run under the suite lock.

use super::attribution;
use super::bundle::{self, LaunchGuard, Pending, Settled, Version, View};
use super::config::Config;
use super::expand;
use super::hook::{safe, Base, FileMode, Hook};
use super::profile;
use super::residue;
use crate::ignore::Ignore;
use crate::input::{identify, list_hash_of_names, par_map, Input, Seen};
use crate::pathutil::from_key;
use crate::proof::{now, Proof};
use crate::run::{Lookup, RunCx, HOOK_ENV};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use std::{fs, io};

#[cfg(test)]
#[path = "engine_oracle.rs"]
mod oracle;
#[cfg(test)]
#[path = "engine_reference.rs"]
mod reference;

/// How many affected units explain names before it counts the rest (spec 3.12).
pub(super) const NAMED: usize = 20;

/// The reason of a unit that has no proof (spec 3.9).
const NEW: &str = "new";

/// The label of a suite that a full command disables when it fails while every unit's proof held (spec 3.4).
pub(crate) const DISAGREEMENT: &str = "the full command failed while every unit's proof held";

/// How long a disagreement waits for a suite lock that another run holds (spec 3.10, E1), and the pause between tries.
const DISAGREE_WAIT: Duration = Duration::from_secs(2);
const DISAGREE_STEP: Duration = Duration::from_millis(20);

/// Whether the engine is on (spec 3.1). `None` when `STOOP_SPLIT` is unset. Otherwise it is on for a value that is not
/// empty, `0`, `false`, `no` or `off` once trimmed and lowercased, and off for a value that is not UTF-8.
pub(crate) fn switch() -> Option<bool> {
    std::env::var_os("STOOP_SPLIT").map(|value| on(&value))
}

fn on(value: &OsStr) -> bool {
    value.to_str().is_some_and(|text| {
        !matches!(
            text.trim().to_ascii_lowercase().as_str(),
            "" | "0" | "false" | "no" | "off"
        )
    })
}

/// What the engine decides for one hooked run (spec 3.10). The first step that matches decides.
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(crate) enum Decision {
    /// Steps E1 to E7: the switch-off path decides, with the reason it gives. A forced run, or a run whose screen refuses,
    /// keeps that path, which is the full command.
    Legacy,
    /// Step E8 for a disabled suite: the full command runs, for this reason.
    Disabled(String),
    /// Steps E10 to E15: the full command runs. `None` keeps the legacy reason.
    Full(Option<String>),
    /// Step E16: no unit is affected, so the run skips.
    Skip(Skipped),
    /// Step E17: every unit of the roster is affected, so the attribution pass runs and keeps versions.
    Pass(Plan),
    /// Step E18: some units are affected, so one launch runs for each of them, and the rest keep their proofs.
    Subset(Plan),
}

/// A skip, with the counts its line names (spec 3.12).
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(crate) struct Skipped {
    /// The roster's units.
    pub(crate) units: usize,
    /// The distinct inputs that the units' proofs name.
    pub(crate) inputs: usize,
    /// Whether the bundle holds versions of units that left the roster. A skip drops them under the suite lock.
    pub(crate) drop: bool,
}

/// The affected set of a decision that launches units (spec 3.9, E17 and E18), in roster order.
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(crate) struct Plan {
    /// The roster's units.
    pub(crate) units: usize,
    /// The distinct inputs that the roster's proofs name, which the subset header counts.
    pub(crate) inputs: usize,
    /// The affected units, in roster order.
    pub(crate) affected: Vec<Affected>,
    /// The names that the listing check excused through the affected units' stored proofs (spec 3.10). Each needs a new
    /// proof of this run that reads it by content, or the run has no verdict.
    pub(crate) excused: Vec<Excused>,
    /// The whole proof's content inputs that changed and that no kept version reads, in path order (spec 3.10, PR 86
    /// review round 2). A new proof of this run must read each by content, or the run has no verdict.
    pub(crate) uncovered: Vec<String>,
    /// Whether the subset runs as one grouped launch of all its affected units (spec 5.1).
    pub(crate) grouped: bool,
}

/// One affected unit (spec 3.9): its reason, which the header and explain name, and the inputs that changed for its
/// proof, which `STOOP_CHANGED_INPUTS` names for its launch (spec 3.11). A unit that has no proof changed no input.
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(crate) struct Affected {
    pub(crate) unit: String,
    pub(crate) why: String,
    pub(crate) changed: Vec<String>,
}

/// A name that an affected unit's stored proof named, and that the listing of a directory in the whole proof holds as an
/// added name (spec 3.10, rv32 and rv34). `units` are the affected units whose stored proofs named it.
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(crate) struct Excused {
    pub(crate) path: String,
    pub(crate) units: Vec<String>,
}

/// A decision with what explain prints for it.
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(crate) struct Verdict {
    pub(crate) decision: Decision,
    /// The affected units with their reasons, in roster order. `None` when the decision came before step E13.
    pub(crate) affected: Option<Vec<(String, String)>>,
    /// Every roster unit holds its proof and the residue is covered. A full run then arms the disagreement check.
    pub(crate) clean: bool,
}

/// Decides a hooked run under the engine. `pending` is the roster the run took, or the roster explain names, and
/// `lookup` is the legacy lookup, which holds the whole proof. The decision reads the store and the tree, and writes
/// nothing.
pub(crate) fn decide(
    cx: &RunCx<'_>,
    config: &Config,
    lookup: &Lookup,
    pending: &Pending,
    store: &Path,
    key: &str,
    max_age: u64,
) -> Verdict {
    let forced = cx.full_reason.is_some();
    let Some(hook) = cx.hook.as_ref() else {
        return plain();
    };
    // Steps E1 to E7 are the switch-off path's screen. A run that refuses there keeps that path, and a forced run is
    // judged only for the disagreement check.
    let started = profile::start();
    let screened = attribution::screen(cx, hook, config, lookup, Ok(pending)).is_ok();
    profile::record("engine.screen", started);
    if !screened && !forced {
        return plain();
    }
    let started = profile::start();
    let view = bundle::view(store, pending, key);
    profile::record("engine.view", started);
    let Some(view) = view else {
        return plain();
    };
    let started = profile::start();
    let judged = Judged::new(cx, pending, &lookup.proofs, max_age)
        .seeded(&lookup.seen)
        .grouping(cx, store);
    profile::record("engine.judged", started);
    let started = profile::start();
    let verdict = judge(&judged, &view);
    profile::record("engine.judge", started);
    if forced {
        return Verdict {
            decision: Decision::Legacy,
            affected: None,
            clean: verdict.clean,
        };
    }
    verdict
}

/// The verdict of a run the switch-off path keeps: no engine decision, and nothing armed.
fn plain() -> Verdict {
    Verdict {
        decision: Decision::Legacy,
        affected: None,
        clean: false,
    }
}

/// The verdict of a locked run that keeps the full command for no engine reason: the legacy path decides (spec 3.10).
pub(super) fn unrun() -> Verdict {
    Verdict {
        decision: Decision::Full(None),
        affected: None,
        clean: false,
    }
}

/// What a decision reads besides the bundle: the roster, the candidate whole proofs, the environment now and the clock.
pub(super) struct Judged<'a> {
    root: &'a Path,
    suite: &'a str,
    roster: &'a [String],
    proofs: &'a [Proof],
    guard: String,
    unit_env: &'a BTreeMap<String, String>,
    unit_env_digest: Option<String>,
    whole_hooks: Vec<&'static str>,
    unit_hooks: Vec<&'static str>,
    max_age: u64,
    now: u64,
    /// Only the unlocked decision may reuse identities from this invocation's lookup.
    seed: Option<&'a Seen>,
    /// The grouped launch of this decision, when grouping is on and the hook takes it (spec 5.1).
    group: Option<Group>,
}

impl<'a> Judged<'a> {
    pub(super) fn new(
        cx: &'a RunCx<'_>,
        pending: &'a Pending,
        proofs: &'a [Proof],
        max_age: u64,
    ) -> Judged<'a> {
        let whole_hooks = cx.runtime_hooks(&BTreeMap::new());
        let unit_hooks = if pending.unit_env().is_empty() {
            whole_hooks.clone()
        } else {
            cx.runtime_hooks(pending.unit_env())
        };
        Judged {
            root: cx.root.as_path(),
            suite: pending.suite(),
            roster: pending.units(),
            proofs,
            guard: guard_now(cx, pending, proofs),
            unit_env: pending.unit_env(),
            unit_env_digest: pending.unit_env_digest(),
            whole_hooks,
            unit_hooks,
            max_age,
            now: now(),
            seed: None,
            group: None,
        }
    }

    fn seeded(mut self, seed: &'a Seen) -> Judged<'a> {
        self.seed = Some(seed);
        self
    }

    /// The grouped form of this decision, when `STOOP_SPLIT_GROUP` is on and the hook takes that form (spec 5.1). `store`
    /// names the list paths that the fit check counts.
    pub(super) fn grouping(mut self, cx: &RunCx<'_>, store: &Path) -> Judged<'a> {
        let group = grouped() && cx.hook.as_ref().is_some_and(expand::groups);
        if !group && self.unit_env.is_empty() {
            return self;
        }
        self.group = Group::new(cx, self.unit_env, store, self.suite, group);
        self
    }
}

/// One environment and argument-size rule for both grouped and single-unit launches.
struct Group {
    hook: Hook,
    cwd: PathBuf,
    env: FitEnvironment,
    stand_in: usize,
    arg_max: usize,
    grouped: bool,
}

enum FitEnvironment {
    Legacy(RefCell<Vec<(OsString, OsString)>>),
    Overlay(RawEnvironment),
}

#[derive(Clone, Copy, Default)]
struct HookRows {
    first: usize,
    total: usize,
    count: usize,
}

/// Byte counts for the environment after the overlay's replace-first setenv operations.
struct RawEnvironment {
    bytes: usize,
    hooks: [HookRows; HOOK_ENV.len()],
}

impl RawEnvironment {
    fn from_rows<'a>(
        rows: impl Iterator<Item = &'a [u8]>,
        overlay: &BTreeMap<String, String>,
    ) -> Self {
        let mut bytes = 0;
        let mut hooks = [HookRows::default(); HOOK_ENV.len()];
        let mut replaced = BTreeSet::new();
        for row in rows {
            let name = row
                .iter()
                .position(|byte| *byte == b'=')
                .map(|at| &row[..at]);
            let serialized = row.len() + 1 + 8;
            if let Some(index) =
                name.and_then(|name| HOOK_ENV.iter().position(|hook| hook.as_bytes() == name))
            {
                let hook = &mut hooks[index];
                if hook.count == 0 {
                    hook.first = serialized;
                }
                hook.count += 1;
                hook.total += serialized;
            }
            if let Some((name, value)) = name
                .and_then(|name| std::str::from_utf8(name).ok())
                .and_then(|name| overlay.get_key_value(name))
            {
                if replaced.insert(name) {
                    bytes += name.len() + value.len() + 2 + 8;
                    continue;
                }
            }
            bytes += serialized;
        }
        for (name, value) in overlay {
            if !replaced.contains(name) {
                bytes += name.len() + value.len() + 2 + 8;
            }
        }
        Self { bytes, hooks }
    }

    fn fits(&self, argv: &[OsString], exports: &[(OsString, OsString)], limit: usize) -> bool {
        let mut bytes = self.bytes + 16;
        for word in argv {
            if word.len() > expand::WORD_MAX {
                return false;
            }
            bytes += word.len() + 1 + 8;
        }
        for (index, name) in HOOK_ENV.iter().enumerate() {
            let hook = self.hooks[index];
            let replacement = exports
                .iter()
                .find(|(key, _)| key == OsStr::new(name))
                .map(|(key, value)| key.len() + value.len() + 2 + 8);
            match replacement {
                Some(replacement) if hook.count > 0 => bytes = bytes - hook.first + replacement,
                Some(replacement) => bytes += replacement,
                None => bytes -= hook.total,
            }
        }
        bytes <= limit / 2
    }
}

/// Snapshot the raw Unix environment in a child. The child does no allocation or environment
/// mutation after fork, and the parent never reads the unsynchronized `environ` pointer.
#[cfg(unix)]
pub(super) fn raw_environment() -> io::Result<Vec<u8>> {
    use std::io::Read;
    use std::os::fd::FromRawFd;

    let mut pipe = [0; 2];
    if unsafe { libc::pipe(pipe.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    for fd in pipe {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
            let error = io::Error::last_os_error();
            unsafe {
                libc::close(pipe[0]);
                libc::close(pipe[1]);
            }
            return Err(error);
        }
    }
    // Linux uses clone directly so a tracer-failure fork shim cannot turn preflight into a launch.
    #[cfg(target_os = "linux")]
    let pid = unsafe { libc::syscall(libc::SYS_clone, libc::SIGCHLD, 0, 0, 0, 0) as libc::pid_t };
    #[cfg(not(target_os = "linux"))]
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let error = io::Error::last_os_error();
        unsafe {
            libc::close(pipe[0]);
            libc::close(pipe[1]);
        }
        return Err(error);
    }
    if pid == 0 {
        unsafe {
            libc::close(pipe[0]);
            #[cfg(target_vendor = "apple")]
            let mut env = *libc::_NSGetEnviron();
            #[cfg(not(target_vendor = "apple"))]
            let mut env = {
                extern "C" {
                    static mut environ: *mut *mut libc::c_char;
                }
                environ
            };
            while !env.is_null() && !(*env).is_null() {
                let row = std::ffi::CStr::from_ptr(*env).to_bytes_with_nul();
                let mut written = 0;
                while written < row.len() {
                    let n = libc::write(
                        pipe[1],
                        row.as_ptr().add(written).cast(),
                        row.len() - written,
                    );
                    if n <= 0 {
                        libc::_exit(1);
                    }
                    written += n as usize;
                }
                env = env.add(1);
            }
            libc::close(pipe[1]);
            libc::_exit(0);
        }
    }
    unsafe { libc::close(pipe[1]) };
    let mut reader = unsafe { std::fs::File::from_raw_fd(pipe[0]) };
    let mut bytes = Vec::new();
    let read = reader.read_to_end(&mut bytes);
    // Closing the pipe before waiting also lets a child exit if reading failed.
    drop(reader);
    let mut status = 0;
    let waited = loop {
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        if waited < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        break waited;
    };
    read?;
    if waited != pid || !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
        return Err(io::Error::other(
            "could not snapshot the launch environment",
        ));
    }
    Ok(bytes)
}

#[cfg(not(unix))]
pub(super) fn raw_environment() -> io::Result<Vec<u8>> {
    Err(io::Error::other("raw launch environment is unavailable"))
}

impl Group {
    fn new(
        cx: &RunCx<'_>,
        unit_env: &BTreeMap<String, String>,
        store: &Path,
        suite: &str,
        grouped: bool,
    ) -> Option<Self> {
        let env = if unit_env.is_empty() {
            FitEnvironment::Legacy(RefCell::new(
                std::env::vars_os()
                    .filter(|(name, _)| {
                        !HOOK_ENV
                            .iter()
                            .any(|var| name.as_os_str() == OsStr::new(var))
                    })
                    .collect(),
            ))
        } else {
            let raw = raw_environment().ok()?;
            if raw.is_empty() {
                FitEnvironment::Overlay(RawEnvironment::from_rows(std::iter::empty(), unit_env))
            } else {
                let rows = raw.strip_suffix(&[0])?.split(|byte| *byte == 0);
                FitEnvironment::Overlay(RawEnvironment::from_rows(rows, unit_env))
            }
        };
        Some(Self {
            hook: cx.hook.as_ref()?.clone(),
            cwd: cx.cwd.clone(),
            env,
            stand_in: bundle::scratch_path_max(store, suite),
            arg_max: expand::arg_max(),
            grouped,
        })
    }

    fn fits_expanded(&self, argv: &[OsString], value: &OsStr, inputs: &OsStr) -> bool {
        let exports = expand::exports(value, inputs, self.stand_in);
        match &self.env {
            FitEnvironment::Legacy(env) => {
                let mut env = env.borrow_mut();
                let inherited = env.len();
                env.extend(exports);
                let fits = expand::fits(argv, &env, self.arg_max);
                env.truncate(inherited);
                fits
            }
            FitEnvironment::Overlay(env) => env.fits(argv, &exports, self.arg_max),
        }
    }

    fn fits_one(&self, root: &Path, unit: &str, changed: &[String]) -> bool {
        let list = |_: FileMode, _: Base| Some(OsString::from("x".repeat(self.stand_in)));
        let Some(launch) = expand::launch(&self.hook, unit, root, &self.cwd, &list) else {
            return false;
        };
        let inputs = expand::inputs_text(root, &self.cwd, changed.iter());
        self.fits_expanded(&launch.argv, &launch.value, &inputs)
    }

    /// Whether a grouped launch fits, using the same effective environment as a singleton.
    fn fits(&self, root: &Path, affected: &[Affected]) -> bool {
        let members: Vec<String> = affected
            .iter()
            .map(|affected| affected.unit.clone())
            .collect();
        let stand_in = self.stand_in;
        let list = |_: FileMode, _: Base| Some(OsString::from("x".repeat(stand_in)));
        let Some(many) = expand::launch_many(&self.hook, &members, root, &self.cwd, &list) else {
            return false;
        };
        let inputs = expand::inputs_text(
            root,
            &self.cwd,
            affected.iter().flat_map(|affected| affected.changed.iter()),
        );
        self.fits_expanded(&many.argv, &many.value, &inputs)
    }
}

pub(super) const UNIT_ENV_FIT: &str =
    "the unit launch environment does not fit on the command line";

/// No added fit work or behavioral change is made for suites without an overlay.
pub(super) fn singleton_fit<'a>(
    cx: &RunCx<'_>,
    pending: &Pending,
    store: &Path,
    launches: impl Iterator<Item = (&'a str, &'a [String])>,
) -> bool {
    if pending.unit_env().is_empty() {
        return true;
    }
    let Some(fit) = Group::new(cx, pending.unit_env(), store, pending.suite(), false) else {
        return false;
    };
    launches
        .into_iter()
        .all(|(unit, changed)| fit.fits_one(cx.root, unit, changed))
}

/// Whether grouped launches are on (spec 5.1): the engine is on, and `STOOP_SPLIT_GROUP` holds a true value.
fn grouped() -> bool {
    switch() == Some(true) && std::env::var_os("STOOP_SPLIT_GROUP").is_some_and(|value| on(&value))
}

/// The guard digest the run would record now (spec 3.6). It is built as `attribution::pass` builds its guard, so a
/// version and the whole proof agree on it.
fn guard_now(cx: &RunCx<'_>, pending: &Pending, proofs: &[Proof]) -> String {
    let ignore = Ignore::new(
        &cx.o.ignore,
        Some(&cx.root.join(".stoopignore")),
        &cx.o.transient,
    );
    LaunchGuard {
        env: super::attribution::guard_env(cx, proofs),
        env_excluded: cx.env_excluded.clone(),
        ignore: ignore.patterns(),
        unit_env: pending.unit_env_digest(),
    }
    .digest()
}

/// The guard digest the whole proof records, which a version's guard is compared with.
fn whole_guard(proof: &Proof, unit_env: Option<String>) -> String {
    LaunchGuard {
        env: proof.env.clone(),
        env_excluded: proof.env_excluded.clone(),
        ignore: proof.ignore.clone().unwrap_or_default(),
        unit_env,
    }
    .digest()
}

/// Spec 3.10 from step E8 on, over the bundle a view holds. It reads the tree and the proofs and never the store, so
/// a run judges again under the suite lock before it writes.
fn judge(cx: &Judged<'_>, view: &View) -> Verdict {
    // E8: a disabled suite runs whole, and the reason names it.
    if let Some(label) = &view.disabled {
        return verdict(
            Decision::Disabled(format!("suite {} is disabled: {label}", cx.suite)),
            None,
            false,
        );
    }
    // E9: no roster unit has a proof yet. The full command decides the verdict, and its passing run learns the unit
    // proofs (spec 3.10, completion; issue #84). No attribution pass may decide here: its verdict is not the full one.
    if cx.roster.iter().all(|unit| {
        view.units
            .get(unit)
            .is_none_or(|versions| versions.is_empty())
    }) {
        return verdict(Decision::Full(None), None, false);
    }
    let proof = cx.proofs.iter().find(|proof| proof.digest() == view.whole);
    let started = profile::start();
    let mut known = Known::new(cx, view);
    profile::record("judge.identities", started);
    let started = profile::start();
    let affected = analyse(cx, view, &known);
    profile::record("judge.analyse", started);
    let checks_started = profile::start();
    let covered = matches!(view.residue, Some((0, _)));
    let clean = affected.is_empty() && covered;
    // E10 to E12 come before the affected units are judged, so their verdicts carry none.
    let Some(proof) = proof else {
        return verdict(
            Decision::Full(Some("the last full run's proof is gone".to_owned())),
            None,
            clean,
        );
    };
    if proof.ignore.is_none() || proof.allow_network != Some(false) {
        return verdict(
            Decision::Full(Some("options changed".to_owned())),
            None,
            false,
        );
    }
    if let Some(id) = crate::proof::missing_runtime_hook(proof, &cx.whole_hooks) {
        return verdict(
            Decision::Full(Some(format!(
                "runtime hook {id} was off when the full command was recorded"
            ))),
            None,
            clean,
        );
    }
    if let Some(mismatch) = crate::input::socket_root_mismatch(cx.root, proof.inputs.iter()) {
        return verdict(
            Decision::Full(Some(format!("{} {}", safe(&mismatch.path), mismatch.why))),
            None,
            clean,
        );
    }
    if !affected.is_empty() {
        if let Some(input) = proof
            .inputs
            .iter()
            .find(|input| input.id == crate::input::SOCKET_ABSENT)
        {
            return verdict(
                Decision::Full(Some(format!(
                    "{} belongs to the whole command's socket proof",
                    safe(&input.path)
                ))),
                Some(pairs(&affected)),
                clean,
            );
        }
    }
    if let Some(reason) = leftover(cx, view) {
        return verdict(Decision::Full(Some(reason)), None, clean);
    }
    match &view.residue {
        Some((count, paths)) if *count > 0 => {
            return verdict(
                Decision::Full(Some(residue::reason(*count, paths))),
                None,
                clean,
            );
        }
        Some(_) => {}
        None => {
            return verdict(
                Decision::Full(Some(
                    "the full command has not been matched to its units yet".to_owned(),
                )),
                None,
                clean,
            );
        }
    }
    // E13 onward: the affected units are known, and explain shows them.
    let shown = Some(pairs(&affected));
    if whole_guard(proof, cx.unit_env_digest.clone()) != cx.guard {
        return verdict(
            Decision::Full(Some(
                "the environment changed since the last full run".to_owned(),
            )),
            shown,
            clean,
        );
    }
    if let Some((path, status)) = known
        .current
        .misses
        .iter()
        .min_by(|(a, _), (b, _)| a.cmp(b))
    {
        return verdict(Decision::Full(Some(status.reason(path))), shown, clean);
    }
    if let Some(path) = global_change(cx, view, proof, &mut known) {
        return verdict(
            Decision::Full(Some(format!(
                "{} changed and every unit reads it",
                safe(&path)
            ))),
            shown,
            clean,
        );
    }
    if let Some(reason) = output_missing(cx, view, proof, &mut known.current) {
        return verdict(Decision::Full(Some(reason)), shown, clean);
    }
    // E17 and E18 (spec 3.10, PR 86 review round 2, option B): a changed input that only units which left the roster read
    // has no reader that a launch of this run could check. The full command decides it, before any launch.
    if let Some(path) = departed_only_change(cx, view, proof, &affected, &mut known.current) {
        return verdict(
            Decision::Full(Some(format!(
                "{} changed and only units that left the roster read it",
                safe(&path)
            ))),
            shown,
            clean,
        );
    }
    // A missing roster member that the full command read can also be used by the runner outside that unit. No listing
    // or deleted-input excuse can establish otherwise, even if another unit still reads all of its other inputs.
    if let Some((unit, _)) = view.units.iter().find(|(unit, versions)| {
        !versions.is_empty()
            && cx.roster.binary_search(unit).is_err()
            && proof.inputs.iter().any(|input| {
                input.path == **unit && (input.id.starts_with("f:") || input.id.starts_with("x:"))
            })
    }) {
        return verdict(
            Decision::Full(Some(format!(
                "{} was removed after the full command read it",
                safe(unit)
            ))),
            shown,
            clean,
        );
    }
    // An outside-root input may also drive the full runner outside any unit. Unlike root-relative unit data, there is
    // no tracked directory listing to expose a change there, so the whole proof must still hold for that input.
    if let Some(input) = proof
        .inputs
        .iter()
        .filter(|input| Path::new(&input.path).is_absolute())
        .find(|input| {
            known.current.extend(cx.root, &[input]);
            !known.current.holds(input)
        })
    {
        return verdict(
            Decision::Full(Some(format!(
                "{} changed outside the repository",
                safe(&input.path)
            ))),
            shown,
            clean,
        );
    }
    // An appeared input in a directory the full proof never listed has no listing change to account for the runner's
    // use of the name. Do not let a unit's read alone excuse that appearance.
    if let Some(input) = proof
        .inputs
        .iter()
        .filter(|input| input.id == "a")
        .find(|input| {
            known.current.extend(cx.root, &[input]);
            let appeared = !known.current.absent(input);
            if !appeared {
                return false;
            }
            let parent = Path::new(&input.path)
                .parent()
                .and_then(Path::to_str)
                .unwrap_or("");
            !proof.inputs.iter().chain(&proof.outputs).any(|entry| {
                entry.id.starts_with("dl:")
                    && (entry.path == parent || (parent.is_empty() && entry.path == "."))
            })
        })
    {
        return verdict(
            Decision::Full(Some(format!(
                "{} appeared in an unlisted directory",
                safe(&input.path)
            ))),
            shown,
            clean,
        );
    }
    // A directory that the full command recorded as metadata (`d`) is read by no unit's run, and a catalog listing does
    // not cover a metadata read. Its presence and type must hold (PR 86 review round 5, R5a).
    let dirs: Vec<&Input> = proof
        .inputs
        .iter()
        .filter(|input| input.id == "d" && !Path::new(&input.path).is_absolute())
        .collect();
    known.current.extend(cx.root, &dirs);
    if let Some(input) = dirs.iter().find(|input| !known.current.holds(input)) {
        return verdict(
            Decision::Full(Some(format!(
                "{} changed, and the full command read it as a directory",
                safe(&input.path)
            ))),
            shown,
            clean,
        );
    }
    // A roster unit's own file may change its content, which that unit's run covers. The full command also reads the
    // execute bit and the file type outside any unit's run, so a change in either takes the full form (round 5).
    let owns: Vec<&Input> = proof
        .inputs
        .iter()
        .filter(|input| {
            cx.roster.binary_search(&input.path).is_ok()
                && (input.id.starts_with("f:") || input.id.starts_with("x:"))
        })
        .collect();
    known.current.extend(cx.root, &owns);
    if let Some(input) = owns.iter().find(|input| {
        let id = known.current.id(input);
        !id.is_some_and(|id| {
            (id.starts_with("f:") || id.starts_with("x:"))
                && id.starts_with("x:") == input.id.starts_with("x:")
        })
    }) {
        return verdict(
            Decision::Full(Some(format!(
                "{} changed its type or its execute bit",
                safe(&input.path)
            ))),
            shown,
            clean,
        );
    }
    // A roster unit that the last full run was not judged with is new to the suite. Its file can be one that the runner
    // only checks by a stat, and a stat records the same identity as a read, so no identity shows that the unit was on
    // the roster. Only the roster that the whole proof recorded decides it (round 5, R5b).
    if let Some(unit) = cx
        .roster
        .iter()
        .find(|unit| view.whole_roster.binary_search(unit).is_err())
    {
        return verdict(
            Decision::Full(Some(format!(
                "{} was not on the roster of the last full run",
                safe(unit)
            ))),
            shown,
            clean,
        );
    }
    // A unit the last full command did not read has not been judged by that command. Its own successful launch cannot
    // account for runner policy that rejects the new unit, even when an old unit recorded the path as absent.
    if let Some(unit) = cx.roster.iter().find(|unit| {
        !proof
            .inputs
            .binary_search_by(|input| input.path.as_str().cmp(unit.as_str()))
            .ok()
            .is_some_and(|index| {
                let id = &proof.inputs[index].id;
                id.starts_with("f:") || id.starts_with("x:")
            })
    }) {
        return verdict(
            Decision::Full(Some(format!(
                "{} has not been read by the full command",
                safe(unit)
            ))),
            shown,
            clean,
        );
    }
    // E16 to E18 each need every listing that the whole proof holds to be as it was (see `listings_change`).
    profile::record("judge.checks", checks_started);
    let started = profile::start();
    let listings = listings_change(cx, view, &mut known, proof, &affected);
    profile::record("judge.listings", started);
    let started = profile::start();
    let excused = match listings {
        Ok(excused) => excused,
        Err(reason) => return verdict(Decision::Full(Some(reason)), shown, clean),
    };
    if affected.is_empty() {
        let skip = skipped(cx, view);
        // A skip that drops the versions of units that left the roster takes the full form when those versions hold the
        // last reader of a path (spec 3.8, E16). The full run measures the residue again, without them.
        if skip.drop && units_that_left_held_a_reader(cx, view) {
            return verdict(
                Decision::Full(Some(
                    "the units that left the roster read files that no unit reads now".to_owned(),
                )),
                shown,
                clean,
            );
        }
        profile::record("judge.plan", started);
        return verdict(Decision::Skip(skip), shown, clean);
    }
    if affected.len() < cx.roster.len() {
        if let Some(path) = kept_socket_path(cx, view, &affected) {
            return verdict(
                Decision::Full(Some(format!(
                    "{} belongs to a kept unit's socket proof",
                    safe(path)
                ))),
                shown,
                clean,
            );
        }
    }
    // A deleted input that a stored version of a roster unit reads takes the full form before any launch (PR 86 review
    // round 3). No launch can vouch for an absence it does not read by content.
    if let Some(path) = absent_reader_change(cx, view, proof, &mut known.current) {
        return verdict(
            Decision::Full(Some(format!(
                "{} was removed, and a unit's stored proof reads it",
                safe(&path)
            ))),
            shown,
            clean,
        );
    }
    // E17 and E18: the affected units launch one at a time. Units that are all affected make the attribution pass.
    // A subset of two or more units runs as one grouped launch when grouping is on and that launch fits the command line
    // (spec 5.1, 6). A launch that does not fit takes the full form, and the reason says so.
    let whole = affected.len() == cx.roster.len();
    let uncovered = uncovered_changes(cx, view, &mut known, proof);
    let as_group =
        !whole && affected.len() >= 2 && cx.group.as_ref().is_some_and(|fit| fit.grouped);
    if as_group
        && !cx
            .group
            .as_ref()
            .is_some_and(|group| group.fits(cx.root, &affected))
    {
        return verdict(
            Decision::Full(Some(format!(
                "the {} affected units do not fit on the command line",
                affected.len()
            ))),
            shown,
            clean,
        );
    }
    if !as_group
        && !cx.unit_env.is_empty()
        && !cx.group.as_ref().is_some_and(|fit| {
            affected.iter().all(|unit| {
                fit.fits_one(cx.root, &unit.unit, if whole { &[] } else { &unit.changed })
            })
        })
    {
        return verdict(Decision::Full(Some(UNIT_ENV_FIT.to_owned())), shown, clean);
    }
    let plan = Plan {
        units: cx.roster.len(),
        inputs: skipped(cx, view).inputs,
        affected,
        excused,
        uncovered,
        grouped: as_group,
    };
    profile::record("judge.plan", started);
    verdict(
        if whole {
            Decision::Pass(plan)
        } else {
            Decision::Subset(plan)
        },
        shown,
        clean,
    )
}

fn kept_socket_path<'a>(cx: &Judged<'_>, view: &'a View, affected: &[Affected]) -> Option<&'a str> {
    cx.roster
        .iter()
        .filter(|unit| !affected.iter().any(|item| item.unit == **unit))
        .flat_map(|unit| view.units.get(unit).into_iter().flatten())
        .flat_map(|version| version.inputs.iter())
        .map(|&index| &view.table[index as usize])
        .find(|input| input.id == crate::input::SOCKET_ABSENT)
        .map(|input| input.path.as_str())
}

fn version_socket_root_mismatch(
    root: &Path,
    view: &View,
    version: &Version,
) -> Option<crate::input::Mismatch> {
    crate::input::socket_root_mismatch(
        root,
        version
            .inputs
            .iter()
            .map(|&index| &view.table[index as usize]),
    )
}

/// The decision of a locked run that launches units (spec 3.10). `Ok` carries the plan for E17 and E18. `Err` carries
/// the verdict of every other decision, which the run takes as it stands.
pub(super) fn judge_units(cx: &Judged<'_>, view: &View) -> Result<Plan, Box<Verdict>> {
    let verdict = judge(cx, view);
    match verdict.decision {
        Decision::Pass(plan) | Decision::Subset(plan) => Ok(plan),
        decision => Err(Box::new(Verdict {
            decision,
            affected: verdict.affected,
            clean: verdict.clean,
        })),
    }
}

/// Completion after a recorded full run learns every unit without a valid exact version, in roster order.
/// It declines when the suite is disabled or the residue is known and empty.
pub(super) fn learn(cx: &Judged<'_>, view: &View) -> Result<Vec<String>, &'static str> {
    if view.disabled.is_some() {
        return Err("the suite is disabled");
    }
    // The residue that completion measures belongs to the whole proof the bundle holds. A bundle that holds another proof
    // was written by another run, so this run learns nothing (spec 3.10, PR 86 review round 1).
    if !cx.proofs.iter().any(|proof| proof.digest() == view.whole) {
        return Err("the bundle holds another whole proof");
    }
    let wanted = view.residue.as_ref().is_none_or(|(count, _)| *count > 0);
    let versions_current = bundle::versions_hold_current_unit_env(
        cx.unit_env_digest.as_deref(),
        view.units
            .values()
            .flatten()
            .map(|version| version.unit_env.as_deref()),
    );
    if !wanted && versions_current {
        return Err("the residue is known and empty");
    }
    Ok(learning_units(cx, view, versions_current).0)
}

fn learning_units(cx: &Judged<'_>, view: &View, versions_current: bool) -> (Vec<String>, bool) {
    let known = Known::new(cx, view);
    let mut units: Vec<String> = analyse(cx, view, &known)
        .into_iter()
        .map(|affected| affected.unit)
        .collect();
    if !versions_current {
        units.extend(
            cx.roster
                .iter()
                .filter(|unit| {
                    view.units.get(*unit).is_some_and(|versions| {
                        versions
                            .iter()
                            .any(|version| version.unit_env != cx.unit_env_digest)
                    })
                })
                .cloned(),
        );
    }
    let mut inexact = inexact_only(cx, &known).peekable();
    let has_inexact = inexact.peek().is_some();
    if has_inexact {
        units.extend(inexact.cloned());
    }
    if !versions_current || has_inexact {
        units.sort_unstable();
        units.dedup();
    }
    (units, has_inexact)
}

/// Whether every roster unit holds a valid exact version, which lets the residue be confirmed.
pub(super) fn holds(cx: &Judged<'_>, view: &View) -> bool {
    let known = Known::new(cx, view);
    bundle::versions_hold_current_unit_env(
        cx.unit_env_digest.as_deref(),
        view.units
            .values()
            .flatten()
            .map(|version| version.unit_env.as_deref()),
    ) && analyse(cx, view, &known).is_empty()
        && inexact_only(cx, &known).next().is_none()
}

/// Units with a valid inexact version, but no valid exact version, in roster order.
fn inexact_only<'a>(
    cx: &'a Judged<'_>,
    known: &'a Known<'_, '_>,
) -> impl Iterator<Item = &'a String> + 'a {
    cx.roster.iter().enumerate().filter_map(|(index, unit)| {
        let versions = known.versions[index]?;
        let valid = &known.valid[index];
        let any_inexact = versions.iter().any(|version| !version.exact);
        let exact = versions
            .iter()
            .zip(valid)
            .any(|(version, valid)| version.exact && *valid);
        let inexact = versions
            .iter()
            .zip(valid)
            .any(|(version, valid)| !version.exact && *valid);
        (any_inexact && !exact && inexact).then_some(unit)
    })
}

/// Whether the versions of the units that left the roster hold the last reader of a path that the roster's units no
/// longer read (spec 3.8). The view holds what each version reads.
fn units_that_left_held_a_reader(cx: &Judged<'_>, view: &View) -> bool {
    let readers = |in_roster: bool| {
        bundle::reader_map(
            view.units
                .iter()
                .filter(|(unit, _)| cx.roster.binary_search(*unit).is_ok() == in_roster)
                .flat_map(|(_, versions)| versions.iter())
                .flat_map(|version| {
                    version
                        .inputs
                        .iter()
                        .map(|&index| &view.table[index as usize])
                }),
        )
    };
    let removed = readers(false);
    !removed.is_empty() && bundle::lost_reader(&removed, &readers(true))
}

/// The whole proof's content inputs that a subset or an attribution pass must see covered (spec 3.10, PR 86 review round
/// 2). A kept version is a roster unit's valid version, and it holds the identity of each path it reads by content, so
/// such an input is covered. An input that no kept version reads, and whose identity moved since the whole proof, is
/// uncovered: only a new proof of this run can vouch for it. A deleted input is not one. Its readers are affected, or
/// they departed, and the loss is taken in full at the next run (spec 3.8, item 1).
fn uncovered_changes(
    cx: &Judged<'_>,
    view: &View,
    known: &mut Known<'_, '_>,
    proof: &Proof,
) -> Vec<String> {
    let kept: BTreeSet<&str> = known
        .versions
        .iter()
        .zip(&known.valid)
        .flat_map(|(versions, valid)| {
            versions
                .iter()
                .flat_map(|versions| versions.iter())
                .zip(valid)
        })
        .filter(|(_, valid)| **valid)
        .flat_map(|(version, _)| version.inputs.iter())
        .map(|&index| &view.table[index as usize])
        .filter(|input| bundle::content_id(&input.id))
        .map(|input| input.path.as_str())
        .collect();
    let inputs: Vec<&Input> = proof
        .inputs
        .iter()
        .filter(|input| bundle::content_id(&input.id) && !input.id.starts_with("dl:"))
        .filter(|input| !kept.contains(input.path.as_str()))
        .collect();
    known.current.extend(cx.root, &inputs);
    let mut paths: Vec<String> = inputs
        .iter()
        .filter(|&&input| !known.current.holds(input) && !known.current.absent(input))
        .map(|&input| input.path.clone())
        .collect();
    paths.sort();
    paths.dedup();
    paths
}

/// The first changed whole-proof input, in path order, that only units which left the roster read by content (spec 3.10,
/// PR 86 review round 2). A roster version, valid or stale, that reads an input keeps it out: the after-launch rule checks
/// an input that an affected unit's stored version reads. An unchanged input is not a change, and a deleted input is not
/// one either: its readers are affected or departed, and the next run takes the loss in full.
fn departed_only_change(
    cx: &Judged<'_>,
    view: &View,
    proof: &Proof,
    affected: &[Affected],
    current: &mut Current<'_>,
) -> Option<String> {
    if affected.is_empty() {
        return None;
    }
    // Each path, with whether a roster version reads it by content, and whether a departed version does.
    let mut readers: BTreeMap<&str, (bool, bool)> = BTreeMap::new();
    for (unit, versions) in &view.units {
        let roster = cx.roster.binary_search(unit).is_ok();
        for version in versions {
            for &index in &version.inputs {
                let input = &view.table[index as usize];
                if bundle::content_id(&input.id) {
                    let (live, gone) = readers.entry(input.path.as_str()).or_default();
                    if roster {
                        *live = true;
                    } else {
                        *gone = true;
                    }
                }
            }
        }
    }
    let inputs: Vec<&Input> = proof
        .inputs
        .iter()
        .filter(|input| bundle::content_id(&input.id) && !input.id.starts_with("dl:"))
        .filter(|input| {
            readers
                .get(input.path.as_str())
                .is_some_and(|&(live, gone)| gone && !live)
        })
        .collect();
    current.extend(cx.root, &inputs);
    let mut paths: Vec<String> = inputs
        .iter()
        .filter(|input| !current.holds(input) && !current.absent(input))
        .map(|input| input.path.clone())
        .collect();
    paths.sort();
    paths.into_iter().next()
}

/// The first changed whole-proof input that is absent now, and that a stored version of any unit reads, live or departed (PR 86
/// review round 3). A launch does not vouch for an absence unless it reads the path by content, and a failed open is no
/// content read. A unit that still lists the path may also stop listing it in this step. The full command decides it.
fn absent_reader_change(
    cx: &Judged<'_>,
    view: &View,
    proof: &Proof,
    current: &mut Current<'_>,
) -> Option<String> {
    // A departed unit's own file is not checked here: the full command no longer runs that unit, so its absence changes
    // no verdict. Its other inputs, and every input of a unit still in the roster, are checked.
    let live: BTreeSet<&str> = view
        .units
        .iter()
        .flat_map(|(unit, versions)| {
            let roster = cx.roster.binary_search(unit).is_ok();
            versions
                .iter()
                .flat_map(|version| version.inputs.iter())
                .map(|&index| view.table[index as usize].path.as_str())
                .filter(move |path| roster || *path != unit.as_str())
        })
        .collect();
    let inputs: Vec<&Input> = proof
        .inputs
        .iter()
        .filter(|input| bundle::content_id(&input.id) && !input.id.starts_with("dl:"))
        .filter(|input| live.contains(input.path.as_str()))
        .collect();
    current.extend(cx.root, &inputs);
    let mut paths: Vec<String> = inputs
        .iter()
        .filter(|input| !current.holds(input) && current.absent(input))
        .map(|input| input.path.clone())
        .collect();
    paths.sort();
    paths.into_iter().next()
}

fn verdict(decision: Decision, affected: Option<Vec<(String, String)>>, clean: bool) -> Verdict {
    Verdict {
        decision,
        affected,
        clean,
    }
}

/// The reason and unit of each affected unit, as explain names them.
fn pairs(affected: &[Affected]) -> Vec<(String, String)> {
    affected
        .iter()
        .map(|affected| (affected.unit.clone(), affected.why.clone()))
        .collect()
}

/// The listing check of spec 3.10, which runs before the skip (E16) and before a subset or an attribution pass (E17 and
/// E18). Every listing that the whole proof holds must be as it was, or its difference must be excused as `listing_holds`
/// allows. The residue leaves out the listings of the catalog walk, so a name that a walked directory gained or lost is
/// seen by no unit's proof, unless a unit lists that directory itself. The whole proof's own `dl:` entries see it. The
/// first directory that is not excused is named in path order, as the legacy lookup names a changed input. When every
/// difference is excused, the names that the stored proofs of affected units excused are returned, so that the run can
/// see a new proof read each one by content (spec 3.10, rv34).
fn listings_change(
    cx: &Judged<'_>,
    view: &View,
    known: &mut Known<'_, '_>,
    proof: &Proof,
    affected: &[Affected],
) -> Result<Vec<Excused>, String> {
    let mut entries: Vec<&Input> = proof
        .inputs
        .iter()
        .chain(&proof.outputs)
        .filter(|input| input.id.starts_with("dl:"))
        .collect();
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    known.current.extend(cx.root, &entries);
    let same: Vec<bool> = entries
        .iter()
        .map(|input| known.current.holds(input))
        .collect();
    if same.iter().all(|&same| same) {
        return Ok(Vec::new());
    }
    let recorded: BTreeSet<&str> = proof
        .inputs
        .iter()
        .chain(&proof.outputs)
        .filter(|input| input.id != "a")
        .map(|input| input.path.as_str())
        .collect();
    let valid = covered_reads(view, known, &recorded);
    let rerun = rerun_reads(view, affected, &recorded);
    let read_entries: BTreeSet<&str> = proof
        .inputs
        .iter()
        .filter(|input| input.id.starts_with("f:") || input.id.starts_with("x:"))
        .map(|input| input.path.as_str())
        .collect();
    let directories: Vec<&str> = entries
        .iter()
        .zip(&same)
        .filter(|(_, same)| !**same)
        .map(|(input, _)| input.path.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let listings = par_map(&directories, |path| listed(&from_key(cx.root, path)));
    let listings: HashMap<_, _> = directories.into_iter().zip(listings).collect();
    let state = ListingState {
        root: cx.root,
        view,
        roster: cx.roster,
        current: &known.current,
        read_entries: &read_entries,
    };
    for (input, held) in entries.iter().zip(&same) {
        if !held
            && !listing_holds(
                &state,
                input,
                listings.get(input.path.as_str()).and_then(Option::as_deref),
            )
        {
            return Err(format!("{} changed", safe(&input.path)));
        }
    }
    let changed: BTreeSet<&str> = entries
        .iter()
        .zip(&same)
        .filter(|(input, held)| !**held && !matches!(input.path.as_str(), "" | "."))
        .map(|(input, _)| input.path.as_str())
        .collect();
    Ok(rerun
        .into_iter()
        .filter(|(path, _)| {
            if valid.contains(path) || recorded.contains(path.as_str()) {
                return false;
            }
            let path = Path::new(path);
            let Some(dir) = path.parent().and_then(Path::to_str) else {
                return false;
            };
            let Some(name) = path.file_name() else {
                return false;
            };
            changed.contains(dir)
                && listings
                    .get(dir)
                    .and_then(Option::as_ref)
                    .is_some_and(|entries| {
                        entries.iter().any(|(entry, regular)| {
                            *regular && entry.as_slice() == name.as_encoded_bytes()
                        })
                    })
        })
        .map(|(path, units)| Excused { path, units })
        .collect())
}

/// Independent listing calculation used by the identity-equivalence test.
#[cfg(test)]
fn listing_matches(root: &Path, recorded: &Input) -> bool {
    match (
        recorded.id.strip_prefix("dl:"),
        listed(&from_key(root, &recorded.path)),
    ) {
        (Some(digest), Some(entries)) => {
            let mut names: Vec<Vec<u8>> = entries.into_iter().map(|(name, _)| name).collect();
            list_hash_of_names(&mut names) == digest
        }
        _ => false,
    }
}

/// The paths that a valid version of a roster unit reads by content, and that the whole proof did not hold as present
/// (spec 3.10, E16). A file such as a unit's flag can appear after the whole proof. The unit's version verified its
/// identity, so the unit's own proof covers the file. A version that does not hold covers nothing, and neither does a
/// unit that has left the roster.
fn covered_reads(
    view: &View,
    known: &Known<'_, '_>,
    recorded: &BTreeSet<&str>,
) -> BTreeSet<String> {
    let mut reads = BTreeSet::new();
    let mut counted = vec![false; view.table.len()];
    for (versions, validity) in known.versions.iter().zip(&known.valid) {
        for (version, valid) in versions
            .iter()
            .flat_map(|versions| versions.iter())
            .zip(validity)
        {
            if !valid {
                continue;
            }
            for &index in &version.inputs {
                let index = index as usize;
                if std::mem::replace(&mut counted[index], true) {
                    continue;
                }
                let input = &view.table[index];
                let content = input.id.starts_with("f:") || input.id.starts_with("x:");
                if content && !recorded.contains(input.path.as_str()) {
                    reads.insert(input.path.clone());
                }
            }
        }
    }
    reads
}

/// The paths that the stored versions of an affected roster unit name, and that the whole proof did not hold as present,
/// each with the affected units that name it (spec 3.10, E17 and E18). The unit launches in this run, and its new proof
/// decides what it reads, so a path is named whatever its kind: a flag file that the unit stats as absent is covered when
/// it appears (spec 3.10, flag files and S9). Every version of an affected unit is stale, and none is required to hold.
fn rerun_reads(
    view: &View,
    affected: &[Affected],
    recorded: &BTreeSet<&str>,
) -> BTreeMap<String, Vec<String>> {
    let mut reads: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for changed in affected {
        for version in view.units.get(&changed.unit).into_iter().flatten() {
            for &index in &version.inputs {
                let input = &view.table[index as usize];
                if !recorded.contains(input.path.as_str()) {
                    let units = reads.entry(input.path.clone()).or_default();
                    if !units.contains(&changed.unit) {
                        units.push(changed.unit.clone());
                    }
                }
            }
        }
    }
    reads
}

/// Whether a listing that the whole proof records still holds (spec 3.10, E16, as amended for STOP 4 and for files a
/// unit reads). The current names must give the recorded digest. If they do not, the difference must be explained
/// exactly, by three kinds of name:
///
/// - Lost names: the entries under this directory that are absent now, from two sources: the bundle's units with
///   versions (the former members of the roster), and the whole proof's own regular-file
///   entries (`f:` and `x:`).
/// - Added units: roster units under this directory that the whole proof never read, so they did not exist when it was
///   recorded. Each is valid or affected, and an affected unit launches in this run, so each is covered either way.
/// - Other newly added files are not excused: a full runner might execute them
///   independently even when an affected unit also reads them.
///
/// The root never excuses an added name. The candidate is the current names without the added names, plus the lost
/// names. It must give the recorded digest exactly, so any other added or removed name is a change.
struct ListingState<'a> {
    root: &'a Path,
    view: &'a View,
    roster: &'a [String],
    current: &'a Current<'a>,
    read_entries: &'a BTreeSet<&'a str>,
}

fn listing_holds(
    state: &ListingState<'_>,
    recorded: &Input,
    entries: Option<&[(Vec<u8>, bool)]>,
) -> bool {
    let (Some(digest), Some(entries)) = (recorded.id.strip_prefix("dl:"), entries) else {
        return false;
    };
    let mut candidate: Vec<Vec<u8>> = entries.iter().map(|(name, _)| name.clone()).collect();
    if list_hash_of_names(&mut candidate) == digest {
        return true;
    }
    let dir = Path::new(&recorded.path);
    let under = |key: &str| Path::new(key).parent() == Some(dir);
    let excused = !matches!(recorded.path.as_str(), "" | ".");
    let added: BTreeSet<Vec<u8>> = state
        .roster
        .iter()
        .filter(|unit| {
            excused && under(unit.as_str()) && !state.read_entries.contains(unit.as_str())
        })
        .map(String::as_str)
        .filter(|path| excused && under(path))
        .filter_map(|path| {
            Path::new(path)
                .file_name()
                .map(|name| name.as_encoded_bytes().to_vec())
        })
        .collect();
    let lost: BTreeSet<Vec<u8>> = state
        .view
        .units
        .iter()
        .filter(|(unit, versions)| !versions.is_empty() && under(unit.as_str()))
        .map(|(unit, _)| unit.as_str())
        .chain(state.read_entries.iter().copied().filter(|key| under(key)))
        .filter(|key| {
            if !key.starts_with('/') {
                if let Some(id) = state.current.known(key, false) {
                    return id == Some("a");
                }
            }
            is_absent(&from_key(state.root, key))
        })
        .filter_map(|key| {
            Path::new(key)
                .file_name()
                .map(|name| name.as_encoded_bytes().to_vec())
        })
        .collect();
    candidate.retain(|name| {
        !added.contains(name)
            || !entries
                .iter()
                .any(|(entry, regular)| *regular && entry == name)
    });
    candidate.extend(lost);
    list_hash_of_names(&mut candidate) == digest
}

/// One directory read supplies both names and their own file types.
fn listed(dir: &Path) -> Option<Vec<(Vec<u8>, bool)>> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => fs::read_dir(dir)
            .ok()?
            .map(|entry| {
                let entry = entry.ok()?;
                let regular = entry.file_type().is_ok_and(|kind| kind.is_file());
                Some((entry.file_name().as_encoded_bytes().to_vec(), regular))
            })
            .collect(),
        _ => None,
    }
}

/// Whether a path does not exist, which `identify` records as `a` inside the root.
fn is_absent(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err_and(|error| {
        matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
        )
    })
}

/// The ways a previously absent outside name can no longer be trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MissStatus {
    Appeared,
    Unreadable,
}

impl MissStatus {
    fn reason(self, path: &str) -> String {
        match self {
            Self::Appeared => format!("{} appeared outside the repository", safe(path)),
            Self::Unreadable => {
                format!(
                    "could not verify {} was absent outside the repository",
                    safe(path)
                )
            }
        }
    }
}

fn miss_status(root: &Path, path: &str) -> Option<MissStatus> {
    match fs::symlink_metadata(from_key(root, path)) {
        Ok(_) => Some(MissStatus::Appeared),
        Err(error) if crate::oid_attrs::is_absent(&error) => None,
        Err(_) => Some(MissStatus::Unreadable),
    }
}

/// The identities sampled during one judgment, keyed by the exact path and listing mode.
#[derive(Default)]
#[cfg_attr(test, derive(Clone))]
struct Current<'a> {
    entries: Seen,
    seed: Option<&'a Seen>,
    reused: Option<HashSet<(String, bool)>>,
    /// Misses no longer known absent, sampled once per distinct path for this judgment.
    misses: HashMap<String, MissStatus>,
}

impl<'a> Current<'a> {
    fn new(seed: Option<&'a Seen>) -> Self {
        Self {
            entries: Seen::default(),
            seed,
            reused: (seed.is_some() && profile::enabled()).then(HashSet::new),
            misses: HashMap::new(),
        }
    }

    fn needs_read(&mut self, path: &str, listed: bool) -> bool {
        if self.entries.get(path, listed).is_some() {
            return false;
        }
        if self.seed.and_then(|seed| seed.get(path, listed)).is_some() {
            if let Some(reused) = &mut self.reused {
                reused.insert((path.to_owned(), listed));
            }
            return false;
        }
        true
    }

    fn extend(&mut self, root: &Path, entries: &[&Input]) {
        if let [input] = entries {
            if matches!(
                input.id.as_str(),
                crate::input::SOCKET_ABSENT | crate::input::SOCKET_ROOT
            ) {
                return;
            }
            let path = input.path.as_str();
            let listed = input.id.starts_with("dl:");
            if self.needs_read(path, listed) {
                let id = identify(&from_key(root, path), !path.starts_with('/'), listed);
                self.entries.insert(path, listed, id);
            }
            return;
        }
        let mut keys: Vec<(&str, bool)> = entries
            .iter()
            .filter(|input| {
                !matches!(
                    input.id.as_str(),
                    crate::input::SOCKET_ABSENT | crate::input::SOCKET_ROOT
                )
            })
            .map(|input| (input.path.as_str(), input.id.starts_with("dl:")))
            .collect();
        self.extend_keys(root, &mut keys);
    }

    fn extend_keys(&mut self, root: &Path, keys: &mut Vec<(&str, bool)>) {
        keys.sort_unstable();
        keys.dedup();
        keys.retain(|&(path, listed)| self.needs_read(path, listed));
        if keys.is_empty() {
            return;
        }
        let ids = par_map(keys, |&(path, listed)| {
            identify(&from_key(root, path), !path.starts_with('/'), listed)
        });
        for ((path, listed), id) in keys.iter().copied().zip(ids) {
            self.entries.insert(path, listed, id);
        }
    }

    /// The outer option reports whether the key was sampled.
    fn known(&self, path: &str, listed: bool) -> Option<Option<&str>> {
        self.entries
            .get(path, listed)
            .or_else(|| self.seed.and_then(|seed| seed.get(path, listed)))
    }

    /// The current identity of `input`, or `None` when its path cannot be read.
    fn id(&self, input: &Input) -> Option<&str> {
        self.known(&input.path, input.id.starts_with("dl:"))
            .flatten()
    }

    fn holds(&self, input: &Input) -> bool {
        if input.id == crate::input::SOCKET_ROOT {
            return true;
        }
        if input.id == crate::input::SOCKET_ABSENT {
            return crate::input::socket_mismatch(input).is_none();
        }
        self.id(input) == Some(input.id.as_str())
    }

    fn absent(&self, input: &Input) -> bool {
        self.id(input) == Some("a")
    }
}

impl Drop for Current<'_> {
    fn drop(&mut self) {
        if let Some(reused) = &self.reused {
            profile::note(format!(
                "identities read {}, reused {}",
                self.entries.len(),
                reused.len()
            ));
        }
    }
}

/// Version validity and table-entry identities for this judgment only.
struct Known<'v, 'seed> {
    current: Current<'seed>,
    versions: Vec<Option<&'v [Version]>>,
    holds: Vec<bool>,
    valid: Vec<Vec<bool>>,
}

impl<'v, 'seed> Known<'v, 'seed> {
    fn new(cx: &Judged<'seed>, view: &'v View) -> Self {
        Self::with_current(cx, view, Current::new(cx.seed))
    }

    fn with_current(cx: &Judged<'_>, view: &'v View, mut current: Current<'seed>) -> Self {
        let versions: Vec<Option<&[Version]>> = cx
            .roster
            .iter()
            .map(|unit| view.units.get(unit).map(Vec::as_slice))
            .collect();
        let mut referenced = vec![0u8; view.table.len()];
        for version in versions
            .iter()
            .flatten()
            .flat_map(|versions| versions.iter())
        {
            for &index in version.inputs.iter().chain(&version.outputs) {
                referenced[index as usize] |= 1;
            }
            for &index in &version.misses {
                referenced[index as usize] |= 2;
            }
        }
        let mut keys = Vec::new();
        let mut misses = Vec::new();
        for (entry, &references) in view.table.iter().zip(&referenced) {
            if references & 1 != 0
                && !matches!(
                    entry.id.as_str(),
                    crate::input::SOCKET_ABSENT | crate::input::SOCKET_ROOT
                )
            {
                keys.push((entry.path.as_str(), entry.id.starts_with("dl:")));
            }
            if references & 2 != 0 {
                misses.push(entry.path.as_str());
            }
        }
        if !misses.is_empty() {
            misses.sort_unstable();
            misses.dedup();
            let statuses = par_map(&misses, |path| miss_status(cx.root, path));
            current.misses.extend(
                misses
                    .into_iter()
                    .zip(statuses)
                    .filter_map(|(path, status)| status.map(|status| (path.to_owned(), status))),
            );
        }
        // A miss is never an input: it is sampled separately from content identities.
        current.extend_keys(cx.root, &mut keys);
        let holds: Vec<bool> = view
            .table
            .iter()
            .zip(&referenced)
            .map(|(entry, referenced)| referenced & 1 != 0 && current.holds(entry))
            .collect();
        let valid = versions
            .iter()
            .map(|versions| {
                versions
                    .iter()
                    .flat_map(|versions| versions.iter())
                    .map(|version| {
                        !(cx.max_age > 0 && cx.now.saturating_sub(version.created) > cx.max_age)
                            && version.guard == cx.guard
                            && crate::proof::missing_hook(
                                version.runtime_hooks.as_ref(),
                                &cx.unit_hooks,
                            )
                            .is_none()
                            && version_socket_root_mismatch(cx.root, view, version).is_none()
                            && version
                                .inputs
                                .iter()
                                .chain(&version.outputs)
                                .all(|&index| holds[index as usize])
                            && version.misses.iter().all(|&index| {
                                !current
                                    .misses
                                    .contains_key(&view.table[index as usize].path)
                            })
                    })
                    .collect()
            })
            .collect();
        Self {
            current,
            versions,
            holds,
            valid,
        }
    }
}

/// Step E13: affected roster units and their reasons, in roster order.
fn analyse(cx: &Judged<'_>, view: &View, known: &Known<'_, '_>) -> Vec<Affected> {
    let mut affected = Vec::new();
    for (index, unit) in cx.roster.iter().enumerate() {
        let Some(versions) = known.versions[index].filter(|versions| !versions.is_empty()) else {
            affected.push(Affected {
                unit: unit.clone(),
                why: NEW.to_owned(),
                changed: Vec::new(),
            });
            continue;
        };
        if known.valid[index].iter().any(|valid| *valid) {
            continue;
        }
        let judged: Vec<_> = versions
            .iter()
            .map(|version| version_reasons(cx, view, &known.current, version))
            .collect();
        let mut changed: Vec<String> = judged
            .iter()
            .flat_map(|(_, changed)| changed.iter().cloned())
            .collect();
        changed.sort();
        changed.dedup();
        affected.push(Affected {
            unit: unit.clone(),
            why: summary(&judged[0].0),
            changed,
        });
    }
    affected
}

/// Why one version no longer holds, in the order spec 3.9 gives: its age, its environment, its inputs and its outputs.
/// It also returns the inputs that changed, as root-relative keys (spec 3.11).
fn version_reasons(
    cx: &Judged<'_>,
    view: &View,
    current: &Current<'_>,
    version: &Version,
) -> (Vec<String>, Vec<String>) {
    let mut reasons = Vec::new();
    let mut changed = Vec::new();
    if cx.max_age > 0 && cx.now.saturating_sub(version.created) > cx.max_age {
        reasons.push("proof expired".to_owned());
    }
    if version.guard != cx.guard {
        reasons.push("the environment changed".to_owned());
    }
    if let Some(id) = crate::proof::missing_hook(version.runtime_hooks.as_ref(), &cx.unit_hooks) {
        reasons.push(format!("runtime hook {id} was off when it was recorded"));
    }
    if let Some(mismatch) = version_socket_root_mismatch(cx.root, view, version) {
        reasons.push(format!("{} {}", safe(&mismatch.path), mismatch.why));
    }
    for &index in &version.inputs {
        let input = &view.table[index as usize];
        if !current.holds(input) {
            reasons.push(format!("{} changed", safe(&input.path)));
            changed.push(input.path.clone());
        }
    }
    for &index in &version.outputs {
        let output = &view.table[index as usize];
        if !current.holds(output) {
            let verb = if current.absent(output) {
                "missing"
            } else {
                "changed"
            };
            reasons.push(format!("output {} {verb}", safe(&output.path)));
        }
    }
    for &index in &version.misses {
        let path = &view.table[index as usize].path;
        if let Some(status) = current.misses.get(path) {
            reasons.push(status.reason(path));
        }
    }
    (reasons, changed)
}

/// The reason a unit prints: its first reason, and how many more it has (spec 3.9).
fn summary(reasons: &[String]) -> String {
    match reasons.split_first() {
        Some((first, [])) => first.clone(),
        Some((first, rest)) => format!("{first} (+{} more)", rest.len()),
        None => String::new(),
    }
}

/// Step E11 (spec 3.10): a unit with a version that left the roster while its path still exists, whatever its type (a
/// file, a directory or a link). A path that is gone is a removed unit (E16). The first in key order is named.
fn leftover(cx: &Judged<'_>, view: &View) -> Option<String> {
    view.units.iter().find_map(|(unit, versions)| {
        let stays = !versions.is_empty()
            && cx.roster.binary_search(unit).is_err()
            && cx.root.join(unit).symlink_metadata().is_ok();
        stays.then(|| {
            format!(
                "{} is no longer one of the units but still exists",
                safe(unit)
            )
        })
    })
}

/// Step E14, g2 (spec 3.10): a changed input that every roster unit with a proof reads, and whose current identity is not
/// the whole proof's. The first such path in path order is named.
fn global_change(
    cx: &Judged<'_>,
    view: &View,
    proof: &Proof,
    known: &mut Known<'_, '_>,
) -> Option<String> {
    let mut interned: HashMap<&str, usize> = HashMap::new();
    let mut paths = Vec::new();
    let path_ids: Vec<usize> = view
        .table
        .iter()
        .map(|entry| {
            *interned.entry(entry.path.as_str()).or_insert_with(|| {
                let index = paths.len();
                paths.push(entry.path.as_str());
                index
            })
        })
        .collect();
    let mut readers = vec![0usize; paths.len()];
    let mut last_unit = vec![usize::MAX; paths.len()];
    let mut changed = vec![false; paths.len()];
    let mut proven = 0;
    for versions in known
        .versions
        .iter()
        .flatten()
        .filter(|versions| !versions.is_empty())
    {
        let stamp = proven;
        proven += 1;
        for &index in versions.iter().flat_map(|version| version.inputs.iter()) {
            let index = index as usize;
            let path = path_ids[index];
            if last_unit[path] != stamp {
                last_unit[path] = stamp;
                readers[path] += 1;
            }
            if !known.holds[index] {
                changed[path] = true;
            }
        }
    }
    if proven == 0 {
        return None;
    }
    let mut shared: Vec<&str> = paths
        .into_iter()
        .enumerate()
        .filter(|(index, _)| readers[*index] == proven && changed[*index])
        .map(|(_, path)| path)
        .collect();
    shared.sort_unstable();
    shared.into_iter().find_map(|path| {
        let differs = match proof.inputs.iter().find(|input| input.path == path) {
            None => true,
            Some(input) => {
                known.current.extend(cx.root, &[input]);
                !known.current.holds(input)
            }
        };
        differs.then(|| path.to_owned())
    })
}

/// Step E15 (spec 3.10): an output of the whole proof that no roster unit's version lists must still hold. Only such an
/// output is identified.
fn output_missing(
    cx: &Judged<'_>,
    view: &View,
    proof: &Proof,
    current: &mut Current<'_>,
) -> Option<String> {
    let listed: BTreeSet<&str> = cx
        .roster
        .iter()
        .filter_map(|unit| view.units.get(unit))
        .flatten()
        .flat_map(|version| version.outputs.iter())
        .map(|&index| view.table[index as usize].path.as_str())
        .collect();
    proof.outputs.iter().find_map(|output| {
        if listed.contains(output.path.as_str()) {
            return None;
        }
        current.extend(cx.root, &[output]);
        if current.holds(output) {
            return None;
        }
        let verb = if current.absent(output) {
            "is missing"
        } else {
            "is changed"
        };
        Some(format!("output {} {verb}", safe(&output.path)))
    })
}

/// The counts a skip names, and whether it drops versions of units that left the roster (spec 3.10, E16).
fn skipped(cx: &Judged<'_>, view: &View) -> Skipped {
    // Each table entry counts once, however many versions list it.
    let mut counted = vec![false; view.table.len()];
    let mut inputs = 0;
    for unit in cx.roster {
        for version in view.units.get(unit).into_iter().flatten() {
            for &index in &version.inputs {
                let seen = &mut counted[index as usize];
                if !*seen {
                    *seen = true;
                    inputs += 1;
                }
            }
        }
    }
    let drop = view
        .units
        .iter()
        .any(|(unit, versions)| !versions.is_empty() && cx.roster.binary_search(unit).is_err());
    Skipped {
        units: cx.roster.len(),
        inputs,
        drop,
    }
}

/// Settles a skip that drops versions (spec 3.10, E16). Under the suite lock the decision is judged again. When it still
/// skips, the versions go and the skip stands (`None`). When it does not, the decision the lock reads is returned for the
/// run to take. A busy lock leaves the skip standing without a write.
pub(crate) fn settle(
    cx: &RunCx<'_>,
    pending: &Pending,
    lookup: &Lookup,
    store: &Path,
    key: &str,
    max_age: u64,
) -> Option<Decision> {
    let judged = Judged::new(cx, pending, &lookup.proofs, max_age);
    let mut later = None;
    let settled = bundle::drop_stale(store, pending, key, |view| {
        let verdict = judge(&judged, view);
        let skips = matches!(verdict.decision, Decision::Skip(_));
        later = Some(verdict.decision);
        skips
    });
    match settled {
        Settled::Declined => later,
        Settled::Written | Settled::Busy | Settled::Failed => None,
    }
}

/// The skip line (spec 3.12). It keeps the key the legacy skip line keeps, so the MCP explain parser reads it.
pub(crate) fn skip_line(key: &str, skip: &Skipped) -> String {
    format!(
        "stoop: skip {key}: no tracked input changed ({} units, {} inputs)",
        skip.units, skip.inputs
    )
}

/// The lines explain prints after a full command's decision, for steps E10 to E18 (spec 3.12): the residue when it is known
/// and not empty (spec 3.8), the tracked line, and then the affected units. The decision line came first.
pub(crate) fn explain_after(
    store: &Path,
    id: &str,
    units: &[String],
    key: &str,
    affected: Option<&[(String, String)]>,
) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some((count, paths)) = bundle::known_residue(store, id, key) {
        lines.push(residue::line(count, &paths));
    }
    lines.push(attribution::tracked(store, id, units, key));
    for (unit, why) in affected.unwrap_or_default().iter().take(NAMED) {
        lines.push(format!("stoop: affected {}: {why}", safe(unit)));
    }
    let more = affected.map_or(0, <[_]>::len).saturating_sub(NAMED);
    if more > 0 {
        lines.push(format!("stoop: affected: (+{more} more)"));
    }
    lines
}

/// The line explain prints for a full command whose passing run learns the unit proofs (spec 3.12, W7-3). It reads the
/// suite as it stands and writes nothing. A unit with no version leaves the residue unknown after the run, so the line is
/// exact for that case. Otherwise the current residue stands in for the residue that the run measures afterwards.
pub(crate) fn learn_line(
    cx: &RunCx<'_>,
    config: &Config,
    pending: &Pending,
    lookup: &Lookup,
    store: &Path,
    key: &str,
    max_age: u64,
) -> Option<String> {
    let hook = cx.hook.as_ref()?;
    // An untraced run learns nothing. `screen` names that refusal first, so this reads no environment variable itself.
    if let Err(attribution::Refusal::Off) =
        attribution::screen(cx, hook, config, lookup, Ok(pending))
    {
        return None;
    }
    attribution::roster_screen(cx, hook, config, pending).ok()?;
    if !bundle::writable(store) {
        return None;
    }
    let judged = Judged::new(cx, pending, &[], max_age);
    // A changed run records its whole proof, which leaves the residue unknown unless the bundle already holds a known
    // residue for that same proof (`record`, PR 86 review round 2). Completion then learns each unit without a valid
    // version, whatever the residue was before the run. Explain cannot tell the same-proof case before the run, so it
    // names those units here.
    if !pending.unit_env().is_empty() {
        let (units, has_inexact) = match bundle::view(store, pending, key) {
            None => (pending.units().to_vec(), false),
            Some(view) => {
                if view.disabled.is_some() {
                    return None;
                }
                let current = bundle::versions_hold_current_unit_env(
                    judged.unit_env_digest.as_deref(),
                    view.units
                        .values()
                        .flatten()
                        .map(|version| version.unit_env.as_deref()),
                );
                learning_units(&judged, &view, current)
            }
        };
        if !singleton_fit(
            cx,
            pending,
            store,
            units.iter().map(|unit| (unit.as_str(), &[][..])),
        ) {
            return Some(format!(
                "stoop: if the full command passes, {UNIT_ENV_FIT}; skipping completion"
            ));
        }
        return learning_line(units.len(), has_inexact);
    }
    let (lacking, has_inexact) = match bundle::view(store, pending, key) {
        None => (pending.units().len(), false),
        Some(view) => {
            if view.disabled.is_some() {
                return None;
            }
            let known = Known::new(&judged, &view);
            let inexact = inexact_only(&judged, &known).count();
            (analyse(&judged, &view, &known).len() + inexact, inexact > 0)
        }
    };
    learning_line(lacking, has_inexact)
}

fn learning_line(lacking: usize, has_inexact: bool) -> Option<String> {
    (lacking > 0).then(|| {
        if has_inexact {
            format!(
                "stoop: if the full command passes, would launch {lacking} units without a current exact proof, one launch each"
            )
        } else {
            format!(
                "stoop: if the full command passes, would launch {lacking} units without a current proof, one launch each"
            )
        }
    })
}

/// Whether the full command starts with every unit holding, without reusing the earlier lookup sample.
pub(crate) fn disagreement_clean(
    cx: &RunCx<'_>,
    pending: &Pending,
    lookup: &Lookup,
    store: &Path,
    key: &str,
    max_age: u64,
) -> bool {
    bundle::view(store, pending, key).is_some_and(|view| {
        let judged = Judged::new(cx, pending, &lookup.proofs, max_age);
        judge(&judged, &view).clean
    })
}

/// The disagreement check (spec 3.10, E1): a full command that fails while every unit's proof held disables the suite.
/// The suite lock may be held by another run, so the write waits for it for up to `DISAGREE_WAIT`. A disagreement that
/// still cannot be stored is reported. When the state could not be written, the suite's proofs are removed, so that no
/// later run skips on them.
pub(crate) fn disagree(
    cx: &RunCx<'_>,
    pending: &Pending,
    lookup: &Lookup,
    store: &Path,
    key: &str,
    max_age: u64,
) {
    let quiet = cx.o.quiet;
    let id = pending.suite();
    let deadline = Instant::now() + DISAGREE_WAIT;
    let outcome = loop {
        match bundle::disable_full(store, pending, key, DISAGREEMENT, |view| {
            let judged = Judged::new(cx, pending, &lookup.proofs, max_age);
            judge(&judged, view).clean
        }) {
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(DISAGREE_STEP);
            }
            outcome => break outcome,
        }
    };
    match outcome {
        Ok(true) => {
            if !quiet {
                eprintln!(
                    "stoop: suite {id} disabled: {DISAGREEMENT}; run 'stoop forget --units {id}' after fixing it"
                );
            }
        }
        Ok(false) => {}
        Err(error) => {
            let busy = error.kind() == io::ErrorKind::WouldBlock;
            if !busy {
                let _ = bundle::forget(store, id);
            }
            if !quiet {
                let why = if busy {
                    "the suite is busy"
                } else {
                    "its state could not be written"
                };
                eprintln!(
                    "stoop: could not record that the full command failed while every unit held ({why}); run 'stoop forget --units {id}' to be safe"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_raw_environment_bytes(
        rows: &[&[u8]],
        overlay: &[(&str, &str)],
        exports: &[(&str, &str)],
        expected: &[&[u8]],
    ) {
        let overlay = overlay
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        let env = RawEnvironment::from_rows(rows.iter().copied(), &overlay);
        let exports: Vec<_> = exports
            .iter()
            .map(|(name, value)| (OsString::from(name), OsString::from(value)))
            .collect();
        let argv = [OsString::from("runner"), OsString::from("tests/a.t")];
        let bytes = 16
            + argv.iter().map(|word| word.len() + 1 + 8).sum::<usize>()
            + expected.iter().map(|row| row.len() + 1 + 8).sum::<usize>();
        assert!(env.fits(&argv, &exports, bytes * 2));
        assert!(!env.fits(&argv, &exports, bytes * 2 - 1));
    }

    #[test]
    fn uenv_raw_fit_counts_duplicate_overridden_rows() {
        assert_raw_environment_bytes(
            &[b"MODE=old", b"MODE=long duplicate", b"MODE=third"],
            &[("MODE", "new")],
            &[],
            &[b"MODE=new", b"MODE=long duplicate", b"MODE=third"],
        );
    }

    #[test]
    fn uenv_raw_fit_counts_rows_without_equals() {
        assert_raw_environment_bytes(
            &[b"NO_EQUALS", b"A=before"],
            &[("A", "x")],
            &[],
            &[b"NO_EQUALS", b"A=x"],
        );
    }

    #[test]
    fn uenv_raw_fit_counts_empty_rows_and_empty_names() {
        assert_raw_environment_bytes(
            &[b"", b"=orphan", b"=odd=value"],
            &[("A", "x")],
            &[],
            &[b"", b"=orphan", b"=odd=value", b"A=x"],
        );
    }

    #[test]
    fn uenv_raw_fit_counts_non_utf8_names_and_values() {
        assert_raw_environment_bytes(
            &[b"\xff=nonutf", b"V=\xfe"],
            &[("V", "x")],
            &[],
            &[b"\xff=nonutf", b"V=x"],
        );
    }

    #[test]
    fn uenv_raw_fit_keeps_equals_inside_inherited_values() {
        assert_raw_environment_bytes(
            &[b"NAME=val=with=equals", b"OTHER=a=b"],
            &[("NAME", "new")],
            &[],
            &[b"NAME=new", b"OTHER=a=b"],
        );
    }

    #[test]
    fn uenv_raw_fit_keeps_the_inherited_shell_underscore() {
        assert_raw_environment_bytes(
            &[b"_=/usr/bin/runner"],
            &[("A", "x")],
            &[],
            &[b"_=/usr/bin/runner", b"A=x"],
        );
    }

    #[test]
    fn uenv_raw_fit_replaces_first_hook_row_and_unsets_all_when_absent() {
        assert_raw_environment_bytes(
            &[
                b"STOOP_CHANGED=first",
                b"STOOP_CHANGED=second",
                b"STOOP_UNITS=one",
                b"STOOP_UNITS=two",
            ],
            &[("A", "x")],
            &[("STOOP_CHANGED", "new")],
            &[b"STOOP_CHANGED=new", b"STOOP_CHANGED=second", b"A=x"],
        );
    }

    #[cfg(unix)]
    #[test]
    fn uenv_raw_snapshot_observes_environment_after_prior_mutation() {
        const CHILD: &str = "STOOP_RAW_SNAPSHOT_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "run::units::engine::tests::uenv_raw_snapshot_observes_environment_after_prior_mutation",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"));
            return;
        }
        std::env::set_var("UENV_SNAPSHOT_CURRENT", "first");
        let before = raw_environment().unwrap();
        assert!(before
            .split(|byte| *byte == 0)
            .any(|row| row == b"UENV_SNAPSHOT_CURRENT=first"));
        std::env::set_var("UENV_SNAPSHOT_CURRENT", "second");
        let after = raw_environment().unwrap();
        assert!(after
            .split(|byte| *byte == 0)
            .any(|row| row == b"UENV_SNAPSHOT_CURRENT=second"));
        assert!(!after
            .split(|byte| *byte == 0)
            .any(|row| row == b"UENV_SNAPSHOT_CURRENT=first"));
    }

    #[test]
    fn the_switch_is_on_for_a_value_that_is_not_falsy() {
        for value in ["1", "yes", "on", "x"] {
            assert!(on(OsStr::new(value)), "{value}");
        }
        for value in ["", "0", " FALSE ", "no", "Off"] {
            assert!(!on(OsStr::new(value)), "{value:?}");
        }
        #[cfg(unix)]
        assert!(!on(std::os::unix::ffi::OsStrExt::from_bytes(b"\xff")));
    }

    #[test]
    fn a_unit_names_its_first_reason_and_counts_the_rest() {
        assert_eq!(
            summary(&["tests/a.t changed".to_owned()]),
            "tests/a.t changed"
        );
        let reasons = [
            "proof expired".to_owned(),
            "the environment changed".to_owned(),
            "tests/a.t changed".to_owned(),
        ];
        assert_eq!(summary(&reasons), "proof expired (+2 more)");
    }

    #[test]
    fn explain_names_at_most_twenty_affected_units_and_counts_the_rest() {
        let affected: Vec<(String, String)> = (0..23)
            .map(|n| (format!("tests/{n:02}.t"), "new".to_owned()))
            .collect();
        let dir = std::env::temp_dir();
        let lines = explain_after(&dir, "0", &[], "key", Some(&affected));
        let named: Vec<&String> = lines
            .iter()
            .filter(|line| line.contains("affected tests/"))
            .collect();
        assert_eq!(named.len(), NAMED);
        assert_eq!(
            lines.last().map(String::as_str),
            Some("stoop: affected: (+3 more)")
        );
    }

    #[test]
    fn a_skip_line_keeps_the_key_at_its_start() {
        let skip = Skipped {
            units: 3,
            inputs: 7,
            drop: false,
        };
        assert_eq!(
            skip_line("key", &skip),
            "stoop: skip key: no tracked input changed (3 units, 7 inputs)"
        );
    }

    /// A skip counts the roster's inputs only (spec 3.12). A unit that left the roster adds none, though its versions
    /// still make the skip drop them (E16). Killed by counting every table entry.
    #[test]
    fn a_skip_counts_only_the_roster_units_inputs() {
        let table = vec![
            input("tests/a.t", "f:1"),
            input("src/shared.src", "f:2"),
            input("tests/gone.t", "f:3"),
            input("src/gone.src", "f:4"),
        ];
        let units = vec![
            ("tests/a.t", vec![version(1_000, vec![0, 1])]),
            ("tests/gone.t", vec![version(1_000, vec![2, 3])]),
        ];
        let (view, _) = view_of(units, table);
        let roster = vec!["tests/a.t".to_owned()];
        let skip = skipped(&judged(&roster, 0), &view);
        assert_eq!((skip.units, skip.inputs, skip.drop), (1, 2, true));
        assert_eq!(
            skip_line("key", &skip),
            "stoop: skip key: no tracked input changed (1 units, 2 inputs)"
        );
    }

    fn input(path: &str, id: &str) -> Input {
        Input {
            path: path.to_owned(),
            id: id.to_owned(),
            oid: None,
            oid_basis: None,
        }
    }

    /// A view whose table is `table` and whose units are `units`, with every table entry as it is now on disk.
    fn view_of(units: Vec<(&str, Vec<Version>)>, table: Vec<Input>) -> (View, Current<'static>) {
        let mut current = Current::default();
        for entry in &table {
            current.entries.insert(
                &entry.path,
                entry.id.starts_with("dl:"),
                Some(entry.id.clone()),
            );
        }
        let view = View {
            whole: "whole".to_owned(),
            disabled: None,
            table,
            units: units
                .into_iter()
                .map(|(unit, versions)| (unit.to_owned(), versions))
                .collect(),
            residue: None,
            whole_roster: Vec::new(),
        };
        (view, current)
    }

    fn version(created: u64, inputs: Vec<u32>) -> Version {
        Version {
            created,
            exact: true,
            guard: "g".to_owned(),
            unit_env: None,
            inputs,
            outputs: Vec::new(),
            misses: Vec::new(),
            runtime_hooks: None,
        }
    }

    fn judged<'a>(roster: &'a [String], max_age: u64) -> Judged<'a> {
        static EMPTY: std::sync::LazyLock<BTreeMap<String, String>> =
            std::sync::LazyLock::new(BTreeMap::new);
        Judged {
            root: Path::new("."),
            suite: "suite",
            roster,
            proofs: &[],
            guard: "g".to_owned(),
            unit_env: &EMPTY,
            unit_env_digest: None,
            whole_hooks: Vec::new(),
            unit_hooks: Vec::new(),
            max_age,
            now: 1_000,
            seed: None,
            group: None,
        }
    }

    #[test]
    fn a_version_with_another_unit_env_digest_is_invalid() {
        let guard = |unit_env: &str| {
            LaunchGuard {
                env: BTreeMap::new(),
                env_excluded: Vec::new(),
                ignore: Vec::new(),
                unit_env: Some(unit_env.to_owned()),
            }
            .digest()
        };
        let (view, current) = view_of(Vec::new(), Vec::new());
        let mut cx = judged(&[], 0);
        cx.guard = guard("old overlay");
        let mut saved = version(1_000, Vec::new());
        saved.guard = cx.guard.clone();
        assert!(version_reasons(&cx, &view, &current, &saved).0.is_empty());
        cx.guard = guard("new overlay");
        assert_eq!(
            version_reasons(&cx, &view, &current, &saved).0,
            ["the environment changed"]
        );
        let roster = vec!["unit".to_owned()];
        let (view, _) = view_of(vec![("unit", vec![saved])], Vec::new());
        let mut cx = judged(&roster, 0);
        cx.guard = guard("old overlay");
        assert!(Known::new(&cx, &view).valid[0][0]);
        cx.guard = guard("new overlay");
        assert!(!Known::new(&cx, &view).valid[0][0]);
    }

    #[test]
    fn a_unit_version_requires_the_active_runtime_hooks() {
        let roster = vec!["unit".to_owned()];
        let mut cx = judged(&roster, 0);
        let (mut view, current) =
            view_of(vec![("unit", vec![version(1_000, Vec::new())])], Vec::new());
        assert!(Known::new(&cx, &view).valid[0][0]);
        cx.unit_hooks = vec!["fake"];
        assert!(!Known::new(&cx, &view).valid[0][0]);
        assert_eq!(
            version_reasons(&cx, &view, &current, &view.units["unit"][0]).0,
            ["runtime hook fake was off when it was recorded"]
        );
        view.units.get_mut("unit").unwrap()[0].runtime_hooks =
            Some(BTreeSet::from(["fake".into(), "node".into()]));
        assert!(Known::new(&cx, &view).valid[0][0]);
        cx.unit_hooks.push("python");
        assert!(!Known::new(&cx, &view).valid[0][0]);
        cx.unit_hooks.clear();
        view.units.get_mut("unit").unwrap()[0].runtime_hooks = None;
        assert!(Known::new(&cx, &view).valid[0][0]);
    }

    fn inexact_version(inputs: Vec<u32>) -> Version {
        let mut version = version(1_000, inputs);
        version.exact = false;
        version
    }

    fn identity_matrix_view() -> (View, Current<'static>, Vec<String>) {
        let entries = [
            ("tests/a.t", "f:a"),
            ("tests/b.t", "x:b"),
            ("dir", "d"),
            ("listed", "dl:one"),
            ("absent", "a"),
            ("/outside-root", "f:outside"),
            ("link", "l:target"),
            ("unreadable", "u"),
            ("output", "f:out"),
        ];
        let table: Vec<Input> = entries.iter().map(|(path, id)| input(path, id)).collect();
        let mut current = Current::default();
        for entry in &table {
            current.entries.insert(
                &entry.path,
                entry.id.starts_with("dl:"),
                Some(entry.id.clone()),
            );
        }
        let group = || {
            let mut version = inexact_version((0..8).collect());
            version.outputs = vec![8];
            version
        };
        let roster = vec!["tests/a.t".to_owned(), "tests/b.t".to_owned()];
        let (view, _) = view_of(
            vec![("tests/a.t", vec![group()]), ("tests/b.t", vec![group()])],
            table,
        );
        (view, current, roster)
    }

    #[test]
    fn an_inexact_version_holds_while_every_input_of_its_launch_holds() {
        let (view, current, roster) = identity_matrix_view();
        let cx = judged(&roster, 0);
        let known = Known::with_current(&cx, &view, current);
        assert!(analyse(&cx, &view, &known).is_empty());
        assert_eq!(
            inexact_only(&cx, &known).cloned().collect::<Vec<_>>(),
            roster
        );
    }

    #[test]
    fn an_inexact_version_is_affected_by_an_input_only_another_member_read() {
        let (view, mut current, roster) = identity_matrix_view();
        let cx = judged(&roster, 0);
        for entry in &view.table {
            let listed = entry.id.starts_with("dl:");
            current.entries.insert(&entry.path, listed, None);
            let known = Known::with_current(&cx, &view, current.clone());
            let affected: Vec<String> = analyse(&cx, &view, &known)
                .into_iter()
                .map(|unit| unit.unit)
                .collect();
            assert_eq!(affected, roster, "changed identity {}", entry.path);
            current
                .entries
                .insert(&entry.path, listed, Some(entry.id.clone()));
        }
    }

    #[test]
    fn a_valid_exact_version_avoids_reproof_but_a_stale_one_does_not() {
        let table = vec![input("tests/a.t", "f:1")];
        let mut stale = version(1_000, vec![0]);
        stale.guard = "old".to_owned();
        let (mut view, current) = view_of(
            vec![("tests/a.t", vec![inexact_version(vec![0]), stale])],
            table,
        );
        let roster = vec!["tests/a.t".to_owned()];
        let cx = judged(&roster, 0);
        assert_eq!(
            inexact_only(&cx, &Known::with_current(&cx, &view, current.clone())).count(),
            1
        );
        view.units
            .get_mut("tests/a.t")
            .unwrap()
            .push(version(1_000, vec![0]));
        assert_eq!(
            inexact_only(&cx, &Known::with_current(&cx, &view, current)).count(),
            0
        );
        let mut first_stale = version(1_000, vec![0]);
        first_stale.guard = "old".to_owned();
        let (view, current) = view_of(
            vec![("tests/a.t", vec![first_stale, version(1_000, vec![0])])],
            vec![input("tests/a.t", "f:1")],
        );
        let known = Known::with_current(&cx, &view, current);
        assert!(analyse(&cx, &view, &known).is_empty());
    }

    #[test]
    fn the_learn_line_names_inexact_units_with_the_exact_proof_wording() {
        assert_eq!(
            learning_line(2, true).as_deref(),
            Some("stoop: if the full command passes, would launch 2 units without a current exact proof, one launch each")
        );
        assert_eq!(
            learning_line(2, false).as_deref(),
            Some("stoop: if the full command passes, would launch 2 units without a current proof, one launch each")
        );
        assert_eq!(learning_line(0, true), None);
    }

    #[test]
    fn a_valid_inexact_version_still_covers_a_listing_name() {
        let table = vec![input("tests/a.t", "f:1"), input("tests/b.flag", "x:2")];
        let (view, current) = view_of(
            vec![("tests/a.t", vec![inexact_version(vec![0, 1])])],
            table,
        );
        let roster = vec!["tests/a.t".to_owned()];
        let known = Known::with_current(&judged(&roster, 0), &view, current);
        let covered = covered_reads(&view, &known, &BTreeSet::new());
        assert!(covered.contains("tests/b.flag"));
    }

    #[test]
    fn listing_coverage_uses_the_same_identity_kinds_for_inexact_versions() {
        let (view, current, roster) = identity_matrix_view();
        let known = Known::with_current(&judged(&roster, 0), &view, current);
        let covered = covered_reads(&view, &known, &BTreeSet::new());
        for path in ["tests/a.t", "tests/b.t", "/outside-root"] {
            assert!(covered.contains(path), "{path}");
        }
        for path in ["dir", "listed", "absent", "link", "unreadable", "output"] {
            assert!(!covered.contains(path), "{path}");
        }
    }

    #[test]
    fn a_file_a_valid_roster_version_reads_is_covered() {
        let table = vec![input("tests/a.t", "f:1"), input("tests/a.flag", "f:2")];
        let (view, current) = view_of(vec![("tests/a.t", vec![version(1_000, vec![0, 1])])], table);
        let roster = vec!["tests/a.t".to_owned()];
        let known = Known::with_current(&judged(&roster, 0), &view, current);
        let covered = covered_reads(&view, &known, &BTreeSet::new());
        assert!(covered.contains("tests/a.flag"), "{covered:?}");
    }

    #[test]
    fn a_file_read_only_by_an_expired_version_is_not_covered() {
        let table = vec![input("tests/a.t", "f:1"), input("tests/a.flag", "f:2")];
        let versions = vec![version(1_000, vec![0]), version(1, vec![0, 1])];
        let (view, current) = view_of(vec![("tests/a.t", versions)], table);
        let roster = vec!["tests/a.t".to_owned()];
        let known = Known::with_current(&judged(&roster, 100), &view, current);
        let covered = covered_reads(&view, &known, &BTreeSet::new());
        assert!(!covered.contains("tests/a.flag"), "{covered:?}");
    }

    #[test]
    fn a_file_read_only_by_a_version_of_a_unit_that_left_the_roster_is_not_covered() {
        let table = vec![input("tests/b.t", "f:1"), input("tests/a.flag", "f:2")];
        let units = vec![
            ("tests/a.t", vec![version(1_000, vec![1])]),
            ("tests/b.t", vec![version(1_000, vec![0])]),
        ];
        let (view, current) = view_of(units, table);
        let roster = vec!["tests/b.t".to_owned()];
        let known = Known::with_current(&judged(&roster, 0), &view, current);
        let covered = covered_reads(&view, &known, &BTreeSet::new());
        assert!(!covered.contains("tests/a.flag"), "{covered:?}");
    }

    fn test_proof(inputs: Vec<Input>) -> Proof {
        Proof {
            created: 1,
            duration_ms: None,
            argv: Vec::new(),
            cwd: None,
            scope: None,
            shell_identity: None,
            provenance: None,
            env: BTreeMap::new(),
            inputs,
            outputs: Vec::new(),
            removed: Vec::new(),
            ignore: Some(Vec::new()),
            allow_network: Some(false),
            view: None,
            priors: None,
            unplannable: Vec::new(),
            probes: BTreeMap::new(),
            env_excluded: Vec::new(),
            restore: None,
            env_learned: None,
            env_relevance: None,
        }
    }

    #[test]
    fn a_unit_decision_requires_a_compatible_whole_proof() {
        let mut plain = test_proof(Vec::new());
        let (mut view, _) = view_of(vec![("unit", vec![version(1_000, Vec::new())])], Vec::new());
        view.whole = plain.digest();
        view.residue = Some((0, Vec::new()));
        let roster = vec!["unit".to_owned()];
        let proofs = [plain.clone()];
        let mut cx = Judged {
            proofs: &proofs,
            whole_hooks: vec!["fake"],
            ..judged(&roster, 0)
        };
        assert!(matches!(
            judge(&cx, &view).decision,
            Decision::Full(Some(reason)) if reason.contains("runtime hook fake")
        ));

        plain.env_relevance = Some(crate::env_relevance::EnvRelevance {
            active_runtime_hooks: Some(BTreeSet::from(["fake".into()])),
            ..Default::default()
        });
        view.whole = plain.digest();
        let proofs = [plain];
        cx.proofs = &proofs;
        assert!(!matches!(
            judge(&cx, &view).decision,
            Decision::Full(Some(reason)) if reason.contains("runtime hook fake")
        ));
    }

    #[test]
    fn uncovered_changes_do_not_ask_a_launch_to_read_a_deleted_file() {
        let missing = format!(".stoop-missing-test-input-{}", std::process::id());
        assert!(!Path::new(&missing).exists());
        let proof = test_proof(vec![input(&missing, "f:old")]);
        let (view, current) = view_of(Vec::new(), Vec::new());
        let mut known = Known::with_current(&judged(&[], 0), &view, current);
        assert!(uncovered_changes(&judged(&[], 0), &view, &mut known, &proof).is_empty());
    }

    #[test]
    fn a_skip_cannot_drop_the_last_reader_of_a_whole_input() {
        struct Scratch(std::path::PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let root =
            std::env::temp_dir().join(format!("stoop-skip-last-reader-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let root = Scratch(root);
        fs::write(root.0.join("live.t"), "live").unwrap();
        fs::write(root.0.join("only.dat"), "data").unwrap();
        let live = input(
            "live.t",
            &identify(&root.0.join("live.t"), true, false).unwrap(),
        );
        let only = input(
            "only.dat",
            &identify(&root.0.join("only.dat"), true, false).unwrap(),
        );
        let proof = test_proof(vec![live.clone(), only.clone()]);
        let guard = whole_guard(&proof, None);
        let (mut view, _) = view_of(
            vec![
                ("live.t", vec![version(1_000, vec![0])]),
                ("gone.t", vec![version(1_000, vec![1])]),
            ],
            vec![live, only],
        );
        for versions in view.units.values_mut() {
            for version in versions {
                version.guard = guard.clone();
            }
        }
        view.whole = proof.digest();
        view.residue = Some((0, Vec::new()));
        view.whole_roster = vec!["live.t".to_owned()];
        let roster = vec!["live.t".to_owned()];
        let proofs = [proof];
        let cx = Judged {
            root: &root.0,
            proofs: &proofs,
            guard,
            ..judged(&roster, 0)
        };
        assert!(matches!(
            judge(&cx, &view).decision,
            Decision::Full(Some(reason)) if reason.contains("units that left the roster read files")
        ));
    }

    /// A scratch folder with the given files, removed when the test ends.
    struct TreeDir(std::path::PathBuf);

    impl TreeDir {
        fn new(name: &str, files: &[(&str, &str)]) -> TreeDir {
            let root = std::env::temp_dir().join(format!("stoop-r5-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            for (path, body) in files {
                fs::write(root.join(path), body).unwrap();
            }
            TreeDir(root)
        }

        fn entry(&self, path: &str) -> Input {
            input(path, &identify(&self.0.join(path), true, false).unwrap())
        }
    }

    impl Drop for TreeDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn socket_absence_is_checked_for_each_unit_version() {
        let root = TreeDir::new("socket-unit", &[]);
        let canonical = fs::canonicalize(&root.0).unwrap();
        let socket = canonical.join("s");
        let path = socket.to_str().unwrap();
        let (view, _) = view_of(
            vec![("a.t", vec![version(1_000, vec![0, 1])])],
            vec![
                input(path, crate::input::SOCKET_ABSENT),
                input(canonical.to_str().unwrap(), crate::input::SOCKET_ROOT),
            ],
        );
        let roster = vec!["a.t".to_owned()];
        let cx = Judged {
            root: &root.0,
            ..judged(&roster, 0)
        };
        assert!(Known::new(&cx, &view).valid[0][0]);
        let other = TreeDir::new("socket-unit-other", &[]);
        let relocated = Judged {
            root: &other.0,
            ..judged(&roster, 0)
        };
        let wrong_root = Known::new(&relocated, &view);
        assert!(!wrong_root.valid[0][0]);
        let reasons = version_reasons(
            &relocated,
            &view,
            &wrong_root.current,
            &view.units["a.t"][0],
        )
        .0;
        assert!(
            reasons
                .iter()
                .any(|reason| reason.contains("another checkout")),
            "{reasons:?}"
        );
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let known = Known::new(&cx, &view);
        assert!(!known.valid[0][0]);
        let reasons = version_reasons(&cx, &view, &known.current, &view.units["a.t"][0]).0;
        assert!(
            reasons.iter().any(|reason| reason.contains(path)),
            "{reasons:?}"
        );
        drop(listener);
    }

    fn listing_test(
        root: &Path,
        view: &View,
        roster: &[String],
        input: &Input,
        proof: &Proof,
        _covered: &BTreeSet<String>,
    ) -> bool {
        let read_entries = proof
            .inputs
            .iter()
            .filter(|entry| entry.id.starts_with("f:") || entry.id.starts_with("x:"))
            .map(|entry| entry.path.as_str())
            .collect();
        let current = Current::default();
        let state = ListingState {
            root,
            view,
            roster,
            current: &current,
            read_entries: &read_entries,
        };
        let entries = listed(&from_key(root, &input.path));
        listing_holds(&state, input, entries.as_deref())
    }

    #[test]
    fn an_inexact_kept_version_covers_a_changed_whole_input() {
        let root = TreeDir::new("inexact-kept", &[("shared", "new")]);
        let (mut view, _) = view_of(
            vec![("a.t", vec![inexact_version(vec![0])])],
            vec![root.entry("shared")],
        );
        let roster = vec!["a.t".to_owned()];
        let cx = Judged {
            root: &root.0,
            ..judged(&roster, 0)
        };
        let proof = test_proof(vec![input("shared", "f:old")]);
        let mut known = Known::new(&cx, &view);
        assert!(uncovered_changes(&cx, &view, &mut known, &proof).is_empty());
        drop(known);
        view.units.clear();
        let mut known = Known::new(&cx, &view);
        assert_eq!(
            uncovered_changes(&cx, &view, &mut known, &proof),
            ["shared"]
        );
    }

    #[test]
    fn an_inexact_version_still_marks_a_deleted_input_as_read() {
        let root = TreeDir::new("inexact-absent", &[]);
        let (view, _) = view_of(
            vec![("a.t", vec![inexact_version(vec![0])])],
            vec![input("missing", "f:old")],
        );
        let roster = vec!["a.t".to_owned()];
        let cx = Judged {
            root: &root.0,
            ..judged(&roster, 0)
        };
        let proof = test_proof(vec![input("missing", "f:old")]);
        assert_eq!(
            absent_reader_change(&cx, &view, &proof, &mut Current::default()).as_deref(),
            Some("missing")
        );
    }

    #[test]
    fn an_inexact_live_reader_still_covers_a_departed_readers_path() {
        let root = TreeDir::new("inexact-departed", &[("shared", "new")]);
        let table = vec![input("shared", "f:old")];
        let (mut view, _) = view_of(
            vec![
                ("a.t", vec![inexact_version(vec![0])]),
                ("gone.t", vec![version(1_000, vec![0])]),
            ],
            table,
        );
        let roster = vec!["a.t".to_owned()];
        let cx = Judged {
            root: &root.0,
            ..judged(&roster, 0)
        };
        let proof = test_proof(vec![input("shared", "f:old")]);
        let affected = vec![Affected {
            unit: "a.t".to_owned(),
            why: "changed".to_owned(),
            changed: Vec::new(),
        }];
        assert!(!units_that_left_held_a_reader(&cx, &view));
        assert_eq!(
            departed_only_change(&cx, &view, &proof, &affected, &mut Current::default()),
            None
        );
        view.units.remove("a.t");
        assert!(units_that_left_held_a_reader(&cx, &view));
        assert_eq!(
            departed_only_change(&cx, &view, &proof, &affected, &mut Current::default()).as_deref(),
            Some("shared")
        );
    }

    #[test]
    fn inexact_versions_still_participate_in_the_global_input_guard() {
        let root = TreeDir::new("inexact-global", &[("shared", "new")]);
        let (view, _) = view_of(
            vec![
                ("a.t", vec![inexact_version(vec![0])]),
                ("b.t", vec![inexact_version(vec![0])]),
            ],
            vec![input("shared", "f:old")],
        );
        let roster = vec!["a.t".to_owned(), "b.t".to_owned()];
        let cx = Judged {
            root: &root.0,
            ..judged(&roster, 0)
        };
        let proof = test_proof(vec![input("shared", "f:old")]);
        let mut known = Known::new(&cx, &view);
        assert_eq!(
            global_change(&cx, &view, &proof, &mut known).as_deref(),
            Some("shared")
        );
    }

    #[test]
    fn an_inexact_version_still_attributes_its_output_to_the_unit() {
        let root = TreeDir::new("inexact-output", &[]);
        let mut group = inexact_version(Vec::new());
        group.outputs.push(0);
        let (mut view, _) = view_of(vec![("a.t", vec![group])], vec![input("output", "f:old")]);
        let roster = vec!["a.t".to_owned()];
        let cx = Judged {
            root: &root.0,
            ..judged(&roster, 0)
        };
        let mut proof = test_proof(Vec::new());
        proof.outputs.push(input("output", "f:old"));
        assert_eq!(
            output_missing(&cx, &view, &proof, &mut Current::default()),
            None
        );
        view.units.clear();
        assert_eq!(
            output_missing(&cx, &view, &proof, &mut Current::default()).as_deref(),
            Some("output output is missing")
        );
    }

    #[test]
    fn an_inexact_affected_version_supplies_listing_excuses() {
        let (view, _, _) = identity_matrix_view();
        let affected = vec![Affected {
            unit: "tests/a.t".to_owned(),
            why: "changed".to_owned(),
            changed: Vec::new(),
        }];
        let reads = rerun_reads(&view, &affected, &BTreeSet::new());
        for entry in &view.table[..8] {
            assert_eq!(
                reads.get(&entry.path).unwrap(),
                &["tests/a.t"],
                "{}",
                entry.path
            );
        }
    }

    #[test]
    fn r6_listed_directory_must_exist_for_whole_and_unit_proofs() {
        let root = TreeDir::new("listed-shapes", &[]);
        let dir = root.0.join("policy");
        fs::create_dir(&dir).unwrap();
        let listing = input("policy", &identify(&dir, true, true).unwrap());
        let (view, _) = view_of(Vec::new(), vec![listing.clone()]);
        let cx = Judged {
            root: &root.0,
            ..judged(&[], 0)
        };
        let check = |holds| {
            let mut current = Current::default();
            current.extend(&root.0, &[&listing]);
            assert_eq!(listing_matches(&root.0, &listing), holds);
            assert_eq!(current.holds(&listing), holds);
            let input_version = version(1_000, vec![0]);
            let mut output_version = version(1_000, Vec::new());
            output_version.outputs.push(0);
            for version in [&input_version, &output_version] {
                assert_eq!(
                    version_reasons(&cx, &view, &current, version).0.is_empty(),
                    holds
                );
            }
            let roster = vec!["unit".to_owned()];
            let unit_cx = Judged {
                root: &root.0,
                ..judged(&roster, 0)
            };
            for version in [input_version, output_version] {
                let (version_view, _) =
                    view_of(vec![("unit", vec![version])], vec![listing.clone()]);
                assert_eq!(Known::new(&unit_cx, &version_view).valid[0][0], holds);
            }
            let both = version(1_000, vec![0, 1]);
            let (both_view, _) = view_of(
                vec![("unit", vec![both])],
                vec![input("policy", "d"), listing.clone()],
            );
            assert_eq!(Known::new(&unit_cx, &both_view).valid[0][0], holds);
            for output in [false, true] {
                let mut proof = test_proof(if output {
                    Vec::new()
                } else {
                    vec![listing.clone()]
                });
                if output {
                    proof.outputs.push(listing.clone());
                }
                assert_eq!(
                    listings_change(
                        &cx,
                        &view,
                        &mut Known::with_current(&cx, &view, current.clone()),
                        &proof,
                        &[]
                    )
                    .is_ok(),
                    holds,
                    "whole proof output={output}"
                );
            }
        };
        check(true);
        fs::remove_dir(&dir).unwrap();
        check(false);
        fs::write(&dir, "not a directory").unwrap();
        check(false);
        fs::remove_file(&dir).unwrap();
        #[cfg(unix)]
        {
            fs::create_dir(root.0.join("target")).unwrap();
            std::os::unix::fs::symlink("target", &dir).unwrap();
            check(false);
            fs::remove_file(&dir).unwrap();
        }
        fs::create_dir(&dir).unwrap();
        check(true);
    }

    #[test]
    fn r6_listing_excuses_require_the_directory_to_exist() {
        let root = TreeDir::new("listed-excuses", &[]);
        let dir = root.0.join("policy");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("old.flag"), "old").unwrap();
        let listing = input("policy", &identify(&dir, true, true).unwrap());
        let proof = test_proof(vec![root.entry("policy/old.flag")]);
        let (view, _) = view_of(Vec::new(), Vec::new());
        let covered = BTreeSet::new();
        fs::remove_file(dir.join("old.flag")).unwrap();
        assert!(listing_test(
            &root.0,
            &view,
            &[],
            &listing,
            &proof,
            &covered
        ));
        fs::remove_dir(&dir).unwrap();
        assert!(!listing_test(
            &root.0,
            &view,
            &[],
            &listing,
            &proof,
            &covered
        ));
        let cx = Judged {
            root: &root.0,
            ..judged(&[], 0)
        };
        let whole = test_proof(vec![listing.clone(), proof.inputs[0].clone()]);
        assert!(listings_change(&cx, &view, &mut Known::new(&cx, &view), &whole, &[]).is_err());
        fs::create_dir(&dir).unwrap();
        assert!(listing_test(
            &root.0,
            &view,
            &[],
            &listing,
            &proof,
            &covered
        ));
        fs::write(dir.join("old.flag"), "old").unwrap();
        fs::write(dir.join("new.flag"), "new").unwrap();
        let covered = BTreeSet::from(["policy/new.flag".to_owned()]);
        assert!(!listing_test(
            &root.0,
            &view,
            &[],
            &listing,
            &proof,
            &covered
        ));
    }

    /// The proof and view of two units, `live.t` and `other.t`, that one full run judged together over `root`. Each unit's
    /// version reads its own file. The test changes the tree or the view after this.
    fn two_units_judged(root: &TreeDir, extra: Vec<Input>) -> (Proof, View, Vec<String>) {
        let live = root.entry("live.t");
        let other = root.entry("other.t");
        let mut inputs = vec![live.clone(), other.clone()];
        inputs.extend(extra);
        inputs.sort_by(|a, b| a.path.cmp(&b.path));
        let proof = test_proof(inputs);
        let guard = whole_guard(&proof, None);
        let (mut view, _) = view_of(
            vec![
                ("live.t", vec![version(1_000, vec![0])]),
                ("other.t", vec![version(1_000, vec![1])]),
            ],
            vec![live, other],
        );
        for versions in view.units.values_mut() {
            for version in versions {
                version.guard = guard.clone();
            }
        }
        view.whole = proof.digest();
        view.residue = Some((0, Vec::new()));
        view.whole_roster = vec!["live.t".to_owned(), "other.t".to_owned()];
        (proof, view, vec!["live.t".to_owned(), "other.t".to_owned()])
    }

    #[test]
    fn old_or_network_enabled_whole_proof_cannot_skip_units() {
        let root = TreeDir::new("old-options", &[("live.t", "live"), ("other.t", "other")]);
        for (network, ignore) in [
            (None, Some(vec![])),
            (Some(true), Some(vec![])),
            (Some(false), None),
        ] {
            let (mut proof, mut view, roster) = two_units_judged(&root, Vec::new());
            proof.allow_network = network;
            proof.ignore = ignore;
            // The bundle deliberately names the incompatible proof's current digest.
            view.whole = proof.digest();
            let guard = whole_guard(&proof, None);
            let proofs = [proof];
            let cx = Judged {
                root: &root.0,
                proofs: &proofs,
                guard,
                ..judged(&roster, 0)
            };
            assert!(
                matches!(judge(&cx, &view).decision, Decision::Full(Some(reason)) if reason == "options changed"),
                "unit engine used an old or incompatible proof"
            );
        }
    }

    #[test]
    fn r6_a_roster_file_not_read_by_the_whole_command_takes_the_full_form() {
        let root = TreeDir::new("unread-roster", &[("live.t", "live"), ("other.t", "other")]);
        let (mut proof, mut view, roster) = two_units_judged(&root, Vec::new());
        proof.inputs.retain(|input| input.path != "other.t");
        view.whole = proof.digest();
        let guard = whole_guard(&proof, None);
        let proofs = [proof];
        let cx = Judged {
            root: &root.0,
            proofs: &proofs,
            guard,
            ..judged(&roster, 0)
        };
        assert!(matches!(
            judge(&cx, &view).decision,
            Decision::Full(Some(reason)) if reason.contains("other.t has not been read by the full command")
        ));
    }

    #[test]
    fn r5_a_directory_the_full_command_read_as_metadata_takes_the_full_form_when_it_changes() {
        let root = TreeDir::new("metadata", &[("live.t", "live"), ("other.t", "other")]);
        // The full command stat'd `policy`, which is a directory then. It is gone now.
        let (proof, view, roster) = two_units_judged(&root, vec![input("policy", "d")]);
        let guard = whole_guard(&proof, None);
        let proofs = [proof];
        let cx = Judged {
            root: &root.0,
            proofs: &proofs,
            guard,
            ..judged(&roster, 0)
        };
        assert!(
            matches!(
                judge(&cx, &view).decision,
                Decision::Full(Some(reason)) if reason.contains("read it as a directory")
            ),
            "a catalog listing does not cover a metadata read"
        );
    }

    #[test]
    fn r5_a_roster_unit_the_last_full_run_was_not_judged_with_takes_the_full_form() {
        let root = TreeDir::new("roster", &[("live.t", "live"), ("other.t", "other")]);
        let (proof, mut view, roster) = two_units_judged(&root, Vec::new());
        let recorded = proof
            .inputs
            .iter()
            .find(|input| input.path == "other.t")
            .unwrap();
        assert!(recorded.id.starts_with("f:"));
        assert!(view.whole_roster.iter().any(|unit| unit == "other.t"));
        // `other.t` was not on the roster of the full run, even though the full command had read its file.
        view.whole_roster = vec!["live.t".to_owned()];
        let guard = whole_guard(&proof, None);
        let proofs = [proof];
        let cx = Judged {
            root: &root.0,
            proofs: &proofs,
            guard,
            ..judged(&roster, 0)
        };
        assert!(matches!(
            judge(&cx, &view).decision,
            Decision::Full(Some(reason)) if reason.contains("was not on the roster of the last full run")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn r5_an_own_file_that_gains_an_execute_bit_takes_the_full_form() {
        use std::os::unix::fs::PermissionsExt;
        let root = TreeDir::new("bit", &[("live.t", "live"), ("other.t", "other")]);
        let (proof, view, roster) = two_units_judged(&root, Vec::new());
        fs::set_permissions(root.0.join("live.t"), fs::Permissions::from_mode(0o755)).unwrap();
        let guard = whole_guard(&proof, None);
        let proofs = [proof];
        let cx = Judged {
            root: &root.0,
            proofs: &proofs,
            guard,
            ..judged(&roster, 0)
        };
        assert!(matches!(
            judge(&cx, &view).decision,
            Decision::Full(Some(reason)) if reason.contains("its execute bit")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn r6_own_file_type_changed_after_roster_discovery_takes_the_full_form() {
        for kind in ["directory", "link"] {
            let root = TreeDir::new(
                &format!("own-type-{kind}"),
                &[("live.t", "live"), ("other.t", "other")],
            );
            let (proof, view, roster) = two_units_judged(&root, Vec::new());
            let path = root.0.join("live.t");
            fs::remove_file(&path).unwrap();
            if kind == "directory" {
                fs::create_dir(&path).unwrap();
            } else {
                std::os::unix::fs::symlink("other.t", &path).unwrap();
            }
            let guard = whole_guard(&proof, None);
            let proofs = [proof];
            let cx = Judged {
                root: &root.0,
                proofs: &proofs,
                guard,
                ..judged(&roster, 0)
            };
            assert!(
                matches!(
                    judge(&cx, &view).decision,
                    Decision::Full(Some(reason)) if reason.contains("changed its type or its execute bit")
                ),
                "{kind}"
            );
        }
    }

    #[test]
    fn r5_an_own_file_content_change_stays_a_subset() {
        let root = TreeDir::new("content", &[("live.t", "live"), ("other.t", "other")]);
        let (proof, view, roster) = two_units_judged(&root, Vec::new());
        fs::write(root.0.join("live.t"), "changed").unwrap();
        let guard = whole_guard(&proof, None);
        let proofs = [proof];
        let cx = Judged {
            root: &root.0,
            proofs: &proofs,
            guard,
            ..judged(&roster, 0)
        };
        assert!(matches!(judge(&cx, &view).decision, Decision::Subset(_)));
    }

    #[test]
    fn learn_declines_a_bundle_that_holds_another_whole_proof() {
        let table = vec![input("tests/a.t", "f:1")];
        let (view, _) = view_of(vec![("tests/a.t", vec![version(1_000, vec![0])])], table);
        let roster = vec!["tests/a.t".to_owned(), "tests/b.t".to_owned()];
        assert!(learn(&judged(&roster, 0), &view).is_err());
    }

    #[test]
    fn learn_declines_when_the_residue_is_known_and_empty() {
        let roster = vec!["tests/a.t".to_owned()];
        let (mut view, _) = view_of(Vec::new(), Vec::new());
        let proof = Proof {
            created: 1,
            duration_ms: None,
            argv: Vec::new(),
            cwd: None,
            scope: None,
            shell_identity: None,
            provenance: None,
            env: BTreeMap::new(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            removed: Vec::new(),
            ignore: Some(Vec::new()),
            allow_network: Some(false),
            view: None,
            priors: None,
            unplannable: Vec::new(),
            probes: BTreeMap::new(),
            env_excluded: Vec::new(),
            restore: None,
            env_learned: None,
            env_relevance: None,
        };
        view.whole = proof.digest();
        let proofs = [proof];
        let cx = Judged {
            proofs: &proofs,
            ..judged(&roster, 0)
        };
        view.residue = Some((0, Vec::new()));
        assert_eq!(learn(&cx, &view), Err("the residue is known and empty"));
        view.residue = None;
        assert!(learn(&cx, &view).is_ok());
    }

    #[test]
    fn a_residue_is_confirmed_only_when_every_roster_unit_holds_a_version() {
        let table = vec![input("tests/a.t", "f:1")];
        let (view, _) = view_of(vec![("tests/a.t", vec![version(1_000, vec![0])])], table);
        let roster = vec!["tests/a.t".to_owned(), "tests/b.t".to_owned()];
        assert!(!holds(&judged(&roster, 0), &view));
    }
}

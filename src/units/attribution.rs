//! The attribution pass (spec 3.1 to 3.7). A changed run of a hooked suite launches each unit of its roster
//! once, in roster order, under one traced launch each. The launches are `launch_each`, which a subset run
//! shares (spec 3.10, E17 and E18). Each launch is judged by the independence checks in `launch` (spec 3.3): one
//! that breaks a check stops the pass and disables the suite. `stoop explain` asks the same checks, through `screen`
//! and `explain_lines`, so it predicts the decision made here.

use super::bundle::{self, LaunchGuard, Pass, Pending, Scratch, Start, Stored};
use super::config::Config;
use super::engine::Excused;
use super::expand;
use super::fds;
use super::hook::{safe, Base, FileMode, Hook};
use super::independence::{launch_name, Named, Roster, Violation, Written};
use super::launch::{self, Observed, SkippedUnit, Verdict};
use super::policy;
use super::residue;
use crate::ignore::Ignore;
use crate::input::Input;
use crate::pathutil::to_key;
use crate::proof::now;
use crate::run::{self, How, Lookup, Outcome, RunCx};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;
use std::path::Path;

/// The output the pass names when it disables a suite for an over-budget set of proofs (spec 3.6).
pub(super) const OVER_BUDGET: &str = "unit proofs exceed 8 MiB";

fn unrecorded_message(name: &str, why: &str, redact_paths: bool) -> String {
    format!(
        "stoop: not recorded for {name}: {}",
        crate::shim::events::refusal_for_display(why, redact_paths)
    )
}

fn admission_proofs(store: &crate::proof::Store, key: &str) -> Vec<crate::proof::Proof> {
    store.load_checked(key).unwrap_or_default()
}

/// Runs the attribution pass when every condition of spec 3.1 holds. `None` leaves the run to the legacy path,
/// which then runs exactly as it did before this module existed.
pub(crate) fn pass(
    cx: &RunCx<'_>,
    config: &Config,
    lookup: &Lookup,
    pending: &Pending,
    store: &Path,
    key: &str,
    profile_started: Option<std::time::Instant>,
) -> Option<Outcome> {
    let hook = cx.hook.as_ref()?;
    // Checks 1 to 7 are decided by `screen`, which `stoop explain` calls too.
    let pending = screen(cx, hook, config, lookup, Ok(pending)).ok()?;
    // 8 and 9: the bundle is checked without the lock, then again under it. The store's unit folder is
    // excluded by its literal name, wherever the store sits, so no trace of it becomes an input (spec 4.7).
    let ignore = ignore_for(cx, store);
    let (guard, bound) = guard_of_with_proofs(cx, &ignore, pending, &lookup.proofs);
    let quiet = cx.o.quiet;
    let mut bundle_pass: Pass = match bundle::start(store, pending, key, guard) {
        Start::Pass(bundle_pass) => bundle_pass,
        Start::Busy => {
            say(
                quiet,
                format!(
                    "stoop: suite {} is busy in another stoop; running the full command",
                    pending.suite()
                ),
            );
            return None;
        }
        Start::No => return None,
    };
    if let Err(refusal) = bundle_pass.admit_attribution(
        &admission_proofs(cx.store, key),
        cx.root,
        &cx.runtime_hooks(&BTreeMap::new()),
    ) {
        say(quiet, format!("stoop: {refusal}; running the full command"));
        return None;
    }
    let mut bundle_pass = if pending.unit_env().is_empty() {
        bundle_pass
    } else {
        match fit_admitted(bundle_pass, || {
            super::engine::singleton_fit(
                cx,
                pending,
                store,
                pending.units().iter().map(|unit| (unit.as_str(), &[][..])),
            )
        }) {
            Ok(pass) => pass,
            Err(_pass) => {
                say(
                    quiet,
                    format!(
                        "stoop: {}; running the full command",
                        super::engine::UNIT_ENV_FIT
                    ),
                );
                return None;
            }
        }
    };
    super::profile::record("run.total", profile_started);
    super::profile::print();
    let units = pending.units();
    say(
        quiet,
        format!(
            "stoop: attribution pass: {} units, one launch each",
            units.len()
        ),
    );
    let real_root = std::fs::canonicalize(cx.root).unwrap_or_else(|_| cx.root.clone());
    let roster = Roster::new(units);
    let launches: Vec<Vec<String>> = units.iter().map(|unit| vec![unit.clone()]).collect();
    let ran = launch_each(
        cx,
        hook,
        &ignore,
        &bound,
        &mut bundle_pass,
        &launches,
        &roster,
        &mut Named::default(),
        &[],
        &HashMap::new(),
        &real_root,
        &[],
        pending.unit_env(),
    );
    for name in run::HOOK_ENV {
        std::env::set_var(name, "");
    }
    let status = finish(&mut bundle_pass, lookup, pending, &ran, units.len(), quiet);
    Some(Outcome {
        status,
        key: key.to_owned(),
        measure: Default::default(),
        report: Default::default(),
        how: How::Units,
    })
}

/// The fit check takes place only after admission and cannot be skipped by an earlier probe.
fn fit_admitted<T>(pass: T, fits: impl FnOnce() -> bool) -> Result<T, T> {
    if fits() {
        Ok(pass)
    } else {
        Err(pass)
    }
}

/// The ignore set a run's launches are judged with: the command's own rules, with the store's unit folder excluded
/// (spec 4.7). A version's guard is taken from the same set, through `guard_of`.
pub(super) fn ignore_for(cx: &RunCx<'_>, store: &Path) -> Ignore {
    let mut ignore = Ignore::new(
        &cx.o.ignore,
        Some(&cx.root.join(".stoopignore")),
        &cx.o.transient,
    );
    for folder in store_folders(cx.root, store) {
        ignore.exclude_folder(&folder);
    }
    run::shim_exclude(&mut ignore, cx.root);
    ignore
}

/// The guard that a version and a whole proof are judged against, for the ignore set of `ignore_for` (spec 3.6).
pub(super) fn guard_of(cx: &RunCx<'_>, ignore: &Ignore, pending: &Pending) -> LaunchGuard {
    LaunchGuard {
        env: cx.env_now.clone(),
        env_excluded: cx.env_excluded.clone(),
        ignore: ignore.patterns(),
        unit_env: pending.unit_env_digest(),
    }
}

/// Names whose presence or absence is covered by the whole proofs' environment guard.
pub(super) enum Bound {
    All,
    Named(BTreeSet<String>),
}

pub(super) fn guard_of_with_proofs(
    cx: &RunCx<'_>,
    ignore: &Ignore,
    pending: &Pending,
    proofs: &[crate::proof::Proof],
) -> (LaunchGuard, Bound) {
    let bound = bound_names(cx, proofs);
    let mut guard = guard_of(cx, ignore, pending);
    guard.env = bound_env(&cx.env_now, &bound);
    (guard, bound)
}

fn bound_names(cx: &RunCx<'_>, proofs: &[crate::proof::Proof]) -> Bound {
    let mut names = BTreeSet::new();
    for proof in proofs {
        if let Some(comparison) = run::relevant_environment(cx, proof) {
            // Reasons include names that are unset, whereas current contains only present values.
            names.extend(comparison.reasons.into_keys());
        } else {
            return Bound::All;
        }
    }
    Bound::Named(names)
}

fn bound_env(env: &BTreeMap<String, String>, bound: &Bound) -> BTreeMap<String, String> {
    let Bound::Named(names) = bound else {
        return env.clone();
    };
    env.iter()
        .filter(|(name, _)| !crate::env_relevance::requires_mention(name) || names.contains(*name))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

pub(super) fn guard_env(
    cx: &RunCx<'_>,
    proofs: &[crate::proof::Proof],
) -> BTreeMap<String, String> {
    bound_env(&cx.env_now, &bound_names(cx, proofs))
}

fn unbound_hook_name(
    trace: &crate::trace::Trace,
    bound: &Bound,
    unit_env: &BTreeMap<String, String>,
    ignore_env: &[String],
    forced: &[String],
) -> Option<String> {
    if trace
        .shim
        .as_ref()
        .is_some_and(|evidence| evidence.enumerated.is_some())
    {
        // Even Bound::All is built from env_now, which excludes some runner variables.
        return Some("runtime hook evidence: a unit enumerated an environment not fully covered by the enclosing guard".into());
    }
    let Bound::Named(names) = bound else {
        return None;
    };
    trace.shim.as_ref()?.env.iter().find_map(|(name, reason)| {
        (crate::env_relevance::requires_mention(name)
            && !names.contains(name)
            && !unit_env.contains_key(name)
            && (!ignore_env.contains(name) || forced.contains(name)))
        .then(|| {
            format!(
                "runtime hook evidence: {name} was {reason}, and the full command's proof does not name it"
            )
        })
    })
}

/// A skipped unit whose proof a run's own writes broke (spec 3.7). `dir` is set for the listing level, which names the
/// directory whose entries the launch changed. The file level names the path that the launch wrote.
pub(super) struct Breach {
    writer: String,
    key: String,
    dir: Option<String>,
    skipped: String,
}

impl Breach {
    fn line(&self) -> String {
        match &self.dir {
            None => format!(
                "stoop: this run has no verdict (exit 125): {} changed {}, which skipped unit {} reads",
                safe(&self.writer),
                safe(&self.key),
                safe(&self.skipped)
            ),
            Some(dir) => {
                let shown = if dir.is_empty() { "." } else { dir };
                format!(
                    "stoop: this run has no verdict (exit 125): {} changed the entries of {}, which skipped unit {} lists",
                    safe(&self.writer),
                    safe(shown),
                    safe(&self.skipped)
                )
            }
        }
    }
}

/// A name that an affected unit's stored proof named, which the listing check excused, and that no new proof of this run
/// reads by content (spec 3.10, rv34). Nothing covers the name after the run, so the run has no verdict.
pub(super) struct Unread {
    path: String,
    units: Vec<String>,
}

impl Unread {
    fn line(&self) -> String {
        format!(
            "stoop: this run has no verdict (exit 125): {} appeared, and no unit's new proof reads it; earlier proofs of {} named it",
            safe(&self.path),
            safe(&self.units.join(", "))
        )
    }
}

/// What a loop of launches came to (spec 3.7, 3.11).
#[derive(Default)]
pub(super) struct Ran {
    /// The first nonzero launch status, in launch order.
    pub(super) status: i32,
    /// The launches that ran.
    pub(super) ran: usize,
    /// Whether a planned unit was not launched at all, so the run has no verdict from it.
    pub(super) unlaunched: bool,
    /// The launches whose proofs the bundle's budget refused.
    pub(super) over_budget: usize,
    /// The first launch that broke an independence check, by its index in the launch list, and what it broke.
    pub(super) stopped: Option<(usize, Violation)>,
    /// The skipped units whose proofs the run's writes broke (spec 3.7): at most one per level.
    pub(super) breaches: Vec<Breach>,
    /// The units whose new proof this run stored, with the keys their launches read by content (spec 3.10, rv34, rv38).
    pub(super) proven: BTreeMap<String, BTreeSet<String>>,
    /// Gap paths that a newly held proof observed only by stat.
    pub(super) stat_gaps: BTreeSet<String>,
    /// The excused names that no new proof of this run reads by content (spec 3.10, rv34).
    pub(super) unread: Vec<Unread>,
    /// The changed inputs of the whole proof that no kept version and no new proof of this run reads by content (spec
    /// 3.10, PR 86 review round 2). Nothing covers them after the run, so the run has no verdict.
    pub(super) uncovered: Vec<String>,
    /// A hook saw an environment name not covered by the guard or unit environment.
    pub(super) hook_unbound: bool,
    /// The first unit whose launch failed, in launch order. A learning run names it as the disagreement (spec 3.10).
    pub(super) failed: Option<String>,
    /// The first launch that exited 0 without reading one of its members, when that launch was grouped (spec 3.7, C5).
    pub(super) unverified: Option<String>,
    /// A grouped launch could not be traced, so it was not retried without evidence.
    grouped_untraced: bool,
    /// The bundle refused the proof of a grouped launch.
    grouped_over_budget: bool,
    /// The first singleton launch that could not be traced and exited 0. It has no member evidence, so the run has no
    /// verdict (decision A, spec 3.7).
    untraced_success: Option<String>,
}

/// Restores the caller's environment even when a launch returns early or unwinds.
struct ScopedEnv<'a> {
    previous: Vec<(&'a str, Option<OsString>)>,
}

impl<'a> ScopedEnv<'a> {
    fn apply(values: &'a BTreeMap<String, String>) -> Self {
        let mut previous = Vec::with_capacity(values.len());
        for (name, value) in values {
            previous.push((name.as_str(), std::env::var_os(name)));
            std::env::set_var(name, value);
        }
        Self { previous }
    }
}

impl Drop for ScopedEnv<'_> {
    fn drop(&mut self) {
        for (name, value) in self.previous.drain(..).rev() {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
    }
}

/// The launches of a pass or a subset, one traced launch per entry of `launches`, in order (spec 3.3, 3.7, 3.11). An
/// entry holds one unit, or the members of a grouped launch (spec 5.1). Each launch is judged, and its proof replaces the
/// version of each member when it holds. `named` holds the paths exact versions give, and `skipped` the units that are not
/// launched, so a launch that breaks one of them is seen. `changed` gives each launched unit its changed inputs, which the
/// launch exports as `STOOP_CHANGED_INPUTS` (spec 3.11). `gaps` names the changed inputs and the appeared names that no
/// kept version covers. A proof that stats one of them is written with the residue unknown (`Pass::unsettle`, spec 3.8).
#[allow(clippy::too_many_arguments)]
pub(super) fn launch_each(
    cx: &RunCx<'_>,
    hook: &Hook,
    ignore: &Ignore,
    bound: &Bound,
    pass: &mut Pass,
    launches: &[Vec<String>],
    roster: &Roster,
    named: &mut Named,
    skipped: &[SkippedUnit],
    changed: &HashMap<String, Vec<String>>,
    real_root: &Path,
    gaps: &[String],
    unit_env: &BTreeMap<String, String>,
) -> Ran {
    let quiet = cx.o.quiet;
    let forms = expand::list_forms(hook);
    let mut written = Written::default();
    let mut ran = Ran::default();
    let mut listing_breach: Option<Breach> = None;
    for (index, members) in launches.iter().enumerate() {
        let name = safe(&launch_name(members));
        let grouped = members.len() > 1;
        // The launch's list files live in its own folder, which is removed when this iteration ends.
        let mut folder = match pass.scratch() {
            Ok(folder) => folder,
            Err(error) => {
                not_launched(&mut ran, quiet, &name, &error);
                continue;
            }
        };
        let inputs = expand::inputs_text(
            cx.root,
            cx.cwd,
            members
                .iter()
                .flat_map(|unit| changed.get(unit).into_iter().flatten()),
        );
        let lists = match Lists::write(&mut folder, cx.root, cx.cwd, members, &forms, &inputs) {
            Ok(lists) => lists,
            Err(error) => {
                not_launched(&mut ran, quiet, &name, &error);
                continue;
            }
        };
        let Some((argv, value)) = launch_of(hook, members, cx.root, cx.cwd, &|mode, base| {
            lists.get(mode, base)
        }) else {
            not_launched(&mut ran, quiet, &name, &"its arguments cannot be expanded");
            continue;
        };
        export(&lists, &value, &inputs);
        // The root listing before the launch, which the root guard compares with the one after it (spec 3.5).
        let root_before = launch::root_names(cx.root);
        let traced = {
            let _environment = ScopedEnv::apply(unit_env);
            run::launch_traced(
                cx,
                &argv,
                ignore,
                real_root,
                false,
                false,
                (run::Launch::Unit, None),
            )
        };
        let unit_status = match traced {
            // A grouped launch must not run without tracing: then no member's evidence could be checked.
            Err(error) if grouped_trace_failure(&mut ran, grouped, quiet, &name, &error) => {
                continue;
            }
            // A trace that fails before the command starts has run nothing. The unit runs once untraced and keeps no
            // proof. It is never retried traced, because that could run it a second time.
            Err(error) => {
                say(
                    quiet,
                    format!(
                        "stoop: not traced ({}); running {name} without a proof",
                        safe(&error.to_string())
                    ),
                );
                ran.ran += 1;
                let status = {
                    let _environment = ScopedEnv::apply(unit_env);
                    run::plain(&argv, &[])
                };
                record_untraced(&mut ran, status, &name);
                status
            }
            Ok(trace) if trace.exec_failed => {
                not_launched(&mut ran, quiet, &name, &"its command could not be started");
                continue;
            }
            Ok(mut trace) => {
                ran.ran += 1;
                if let Some(reason) =
                    unbound_hook_name(&trace, bound, unit_env, &cx.o.ignore_env, &cx.o.env)
                {
                    trace.unit_refusals.push(reason);
                    ran.hook_unbound = true;
                    // A later record must not persist a known residue beside this refusal.
                    pass.unsettle();
                }
                let mut launch_ignore = ignore.clone();
                run::shim_exclude(&mut launch_ignore, cx.root);
                let observed = Observed::of(&trace, cx.root, real_root, &launch_ignore);
                // A launch that exits 0 must have read the own file of each member, whatever judge reports first (spec
                // 3.7, C5). A coupling diagnostic can come before NeverRan, and it must not turn that into a verdict.
                if let Some(unit) = unverified_member(
                    grouped,
                    index + 1 == launches.len(),
                    observed.status,
                    members,
                    &observed.content,
                ) {
                    ran.unverified = Some(unit);
                }
                let context = launch::Context {
                    root: cx.root,
                    real_root,
                    ignore: &launch_ignore,
                    roster,
                    members,
                    written: &written,
                    named,
                    root_before: &root_before,
                };
                match launch::judge(&context, &trace, &observed) {
                    Verdict::Proven { kept, misses } => {
                        // A stat of a gap path covers it by identity alone. Until the run settles, nothing marks the
                        // residue unknown, so a kill now would leave a known residue beside this proof. Mark it unknown
                        // before the write that stores the proof (spec 3.8, PR 86 review round 3).
                        let gap_stat = |input: &Input| {
                            gaps.contains(&input.path) && !observed.content.contains(&input.path)
                        };
                        if kept.inputs.iter().any(gap_stat) {
                            pass.unsettle();
                        }
                        let olds: Vec<(Vec<Input>, Vec<Input>)> =
                            members.iter().map(|unit| pass.held_of(unit)).collect();
                        let stored = pass.record_with_hooks(
                            members,
                            &kept.inputs,
                            &kept.outputs,
                            &misses,
                            &trace.shim_runtimes,
                            now(),
                        );
                        // A failed write keeps the proof in memory, and the end of the pass writes it (spec 3.11).
                        if matches!(stored, Stored::Stored | Stored::WriteFailed) {
                            ran.stat_gaps.extend(
                                kept.inputs
                                    .iter()
                                    .filter(|input| gap_stat(input))
                                    .map(|input| input.path.clone()),
                            );
                            for unit in members {
                                ran.proven.insert(unit.clone(), observed.content.clone());
                            }
                        }
                        match stored {
                            Stored::OverBudget => budget_refused(&mut ran, grouped),
                            Stored::Stored | Stored::WriteFailed => {
                                for (unit, (old_inputs, old_outputs)) in members.iter().zip(&olds) {
                                    named.forget(unit, &paths(old_inputs), &paths(old_outputs));
                                    named.store(unit, &paths(&kept.inputs), &paths(&kept.outputs));
                                }
                            }
                        }
                    }
                    Verdict::Failed => {}
                    Verdict::Unrecorded(why) => {
                        let redact_paths = std::env::var_os("STOOP_REDACT_PATHS")
                            .is_some_and(|value| value == "1");
                        say(quiet, unrecorded_message(&name, &why, redact_paths));
                    }
                    Verdict::Coupled(violation) => {
                        if let Violation::NeverRan { unit } = &violation {
                            say(
                                quiet,
                                format!(
                                    "stoop: no proof for {}: the launch never read it",
                                    safe(unit)
                                ),
                            );
                        }
                        ran.stopped = Some((index, violation));
                    }
                }
                // The listing level of the 125 rule, judged while the trace is still here (spec 3.7).
                if listing_breach.is_none() {
                    listing_breach = launch::listing(skipped, cx.root, real_root, &trace).map(
                        |(skip, key, dir)| Breach {
                            writer: launch_name(members),
                            key,
                            dir: Some(dir),
                            skipped: skip,
                        },
                    );
                }
                written.add(&observed.writes, members);
                trace.status
            }
        };
        // The first nonzero status in roster order. A failing unit never stops the pass (spec 3.9).
        ran.status = keep(ran.status, unit_status);
        if unit_status != 0 && ran.failed.is_none() {
            ran.failed = members.first().cloned();
        }
        if ran.stopped.is_some() {
            break;
        }
    }
    // The file level of the 125 rule: a launch wrote a path that a skipped unit names (spec 3.7).
    ran.breaches.extend(file_breach(skipped, &written));
    ran.breaches.extend(listing_breach);
    ran
}

/// The argv and the unit value of one launch of `members`: a single unit's launch, or the grouped launch of several (spec
/// 4.12, 5.2).
fn launch_of(
    hook: &Hook,
    members: &[String],
    root: &Path,
    cwd: &Path,
    lists: &dyn Fn(FileMode, Base) -> Option<OsString>,
) -> Option<(Vec<OsString>, OsString)> {
    match members {
        [unit] => {
            expand::launch(hook, unit, root, cwd, lists).map(|launch| (launch.argv, launch.value))
        }
        _ => {
            expand::launch_many(hook, members, root, cwd, lists).map(|many| (many.argv, many.value))
        }
    }
}

/// Exports one launch's variables (spec 3.11, 5.3): the list paths, and the value and the changed inputs unless they are
/// over the list bound, in which case the variable is unset and the list file carries the list.
fn export(lists: &Lists, value: &OsStr, inputs: &OsStr) {
    std::env::set_var("STOOP_CHANGED_FILE", &lists.changed);
    std::env::set_var("STOOP_CHANGED_INPUTS_FILE", &lists.inputs);
    for name in ["STOOP_CHANGED", "STOOP_UNITS"] {
        if expand::listed(value.len()) {
            std::env::set_var(name, value);
        } else {
            std::env::remove_var(name);
        }
    }
    if expand::listed(inputs.len()) {
        std::env::set_var("STOOP_CHANGED_INPUTS", inputs);
    } else {
        std::env::remove_var("STOOP_CHANGED_INPUTS");
    }
}

/// The first skipped unit whose input, output or own file this run wrote, in roster order (spec 3.7). The writer is the
/// first launch that wrote the path.
fn file_breach(skipped: &[SkippedUnit], written: &Written) -> Option<Breach> {
    skipped.iter().find_map(|skip| {
        skip.paths.iter().find_map(|path| {
            written.writer(path).map(|writer| Breach {
                writer,
                key: path.clone(),
                dir: None,
                skipped: skip.unit.clone(),
            })
        })
    })
}

/// A grouped trace error never falls through to an untraced launch, regardless of its error kind. A singleton keeps its
/// untraced fallback, whose exit 0 is no verdict (`record_untraced`).
fn grouped_trace_failure(
    ran: &mut Ran,
    grouped: bool,
    quiet: bool,
    name: &str,
    error: &io::Error,
) -> bool {
    if !grouped {
        return false;
    }
    not_launched(ran, quiet, name, error);
    ran.grouped_untraced = true;
    true
}

/// The member that a launch leaves without its own file read, when the launch exits 0 and that exit would otherwise be
/// the run's verdict (spec 3.7, C5). A grouped launch always checks. A singleton checks only when it is the last launch:
/// a singleton that stops the pass earlier already has no verdict, and its message stays as it was. A stat is not a
/// read, so `content` holds content reads only.
fn unverified_member(
    grouped: bool,
    last: bool,
    status: i32,
    members: &[String],
    content: &BTreeSet<String>,
) -> Option<String> {
    if status != 0 || !(grouped || last) {
        return None;
    }
    members
        .iter()
        .find(|unit| !content.contains(*unit))
        .cloned()
}

/// A singleton launch that could not be traced has no member evidence, so an exit 0 from its plain run is no verdict
/// (decision A). A nonzero status is the launch's own verdict and stands as it is. The rule applies wherever the launches
/// decide the run's exit: a subset run, and an attribution pass that `pass` starts, whose exit is its launches' status
/// (run.rs). Completion after a full run is different: `subset::learn` keeps the full command's status and never calls
/// `finish`, so its untraced launches record no proof and leave the exit as it is.
fn record_untraced(ran: &mut Ran, status: i32, name: &str) {
    if status == 0 && ran.untraced_success.is_none() {
        ran.untraced_success = Some(name.to_owned());
    }
}

/// Records a proof-budget refusal without giving a grouped launch a successful verdict.
fn budget_refused(ran: &mut Ran, grouped: bool) {
    ran.over_budget += 1;
    ran.grouped_over_budget |= grouped;
}

fn no_verdict(ran: &Ran, stopped_early: bool) -> bool {
    ran.unlaunched
        || stopped_early
        || ran.unverified.is_some()
        || ran.untraced_success.is_some()
        || ran.grouped_over_budget
        || !ran.breaches.is_empty()
        || !ran.unread.is_empty()
        || !ran.uncovered.is_empty()
}

/// Settles a run's launches once they end (spec 3.6 to 3.8, 3.11, 3.12): the residue of the whole command, the state
/// a stopped run stores, and the exit status. `planned` is the number of launches the run planned.
pub(super) fn finish(
    pass: &mut Pass,
    lookup: &Lookup,
    pending: &Pending,
    ran: &Ran,
    planned: usize,
    quiet: bool,
) -> i32 {
    let stopped_early = matches!(&ran.stopped, Some((index, _)) if index + 1 < planned);
    let no_verdict = no_verdict(ran, stopped_early);
    // An appeared name that a replaced proof no longer reads by content is covered by nothing once the run ends. A unit
    // that failed or stayed stale keeps the proof that names the name, and that proof relaunches the unit next run (PR 86
    // review round 3).
    let replaced_unread = ran.unread.iter().any(|unread| {
        unread
            .units
            .iter()
            .any(|unit| ran.proven.contains_key(unit))
    });
    // A different successful unit can also store a stat of an unread name while its excusing unit fails. Its proof
    // would otherwise make that name look covered on the next run, even though the excuser's old proof remains.
    let stat_unread = ran
        .unread
        .iter()
        .any(|unread| ran.stat_gaps.contains(&unread.path));
    // Likewise, only a version stored by this run can turn an uncovered content input into a stat-only input.
    let stored_uncovered = pass.held().iter().any(|(unit, inputs, _)| {
        ran.proven.contains_key(unit)
            && inputs
                .iter()
                .any(|input| ran.uncovered.contains(&input.path))
    });
    let unknown = stopped_early
        || ran.unlaunched
        || ran.grouped_over_budget
        || ran.hook_unbound
        || !ran.breaches.is_empty()
        || replaced_unread
        || stat_unread
        || stored_uncovered;
    pass.settle_residue(&lookup.proofs, pending.listings(), unknown);
    // A fresh attribution pass does not honor `unknown` in settle_residue, so clear it explicitly.
    if ran.hook_unbound {
        pass.unsettle();
    }
    let id = pending.suite();
    // The state a stopped run stores is decided by `disabling` (spec 3.6). It is stored under the lock this run holds.
    if let Some(Disabling {
        code,
        label,
        keep_units,
    }) = disabling(
        ran.stopped.as_ref().map(|(_, violation)| violation),
        ran.over_budget > 0,
    ) {
        let stored = if keep_units {
            pass.disable(code, &label)
        } else {
            pass.disable_without_versions(code, &label)
        };
        if stored.is_ok() {
            say(
                quiet,
                format!(
                    "stoop: suite {id} disabled: {label}; run 'stoop forget --units {id}' after fixing it"
                ),
            );
        } else {
            // The state could not be stored, so no proof may stay usable under an enabled suite.
            pass.remove_bundle();
            say(
                quiet,
                format!(
                    "stoop: suite {id} could not store that it is disabled; its unit proofs are removed"
                ),
            );
        }
    }
    // A run with no failing launch has no verdict when a unit was not launched, when it stopped before its last
    // launch, or when a skipped unit's proof no longer holds because of the run's writes (spec 3.7). A stop says how
    // far it got (spec 3.12).
    if ran.status == 0 {
        if stopped_early {
            say(
                quiet,
                format!(
                    "stoop: this run has no verdict (exit 125): only {} of {planned} launches ran",
                    ran.ran
                ),
            );
        }
        if ran.grouped_untraced {
            say(
                quiet,
                "stoop: this run has no verdict (exit 125): the tracer could not start for the grouped launch".to_owned(),
            );
        }
        if ran.grouped_over_budget {
            say(
                quiet,
                "stoop: this run has no verdict (exit 125): the grouped proof exceeded the unit-proof budget".to_owned(),
            );
        }
        if let Some(unit) = &ran.unverified {
            say(
                quiet,
                format!(
                    "stoop: this run has no verdict (exit 125): {} did not run in its launch",
                    safe(unit)
                ),
            );
        }
        if let Some(unit) = &ran.untraced_success {
            say(
                quiet,
                format!(
                    "stoop: this run has no verdict (exit 125): the launch of {unit} could not be traced, so it has no member evidence"
                ),
            );
        }
        for breach in &ran.breaches {
            say(quiet, breach.line());
        }
        for unread in &ran.unread {
            say(quiet, unread.line());
        }
        for path in &ran.uncovered {
            say(
                quiet,
                format!(
                    "stoop: this run has no verdict (exit 125): {} changed, and no unit's new proof reads it",
                    safe(path)
                ),
            );
        }
    }
    exit_status(ran.status, no_verdict)
}

/// The excused names that no new proof of this run reads by content (spec 3.10, rv34, rv38). A unit counts only when this
/// run stored its new proof and its launch read the name's content. A stat is not a read, so a name only stat'ed is unread.
pub(super) fn unread_excuses(
    excused: &[Excused],
    proven: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<Unread> {
    excused
        .iter()
        .filter(|excused| {
            !excused.units.iter().any(|unit| {
                proven
                    .get(unit)
                    .is_some_and(|read| read.contains(&excused.path))
            })
        })
        .map(|excused| Unread {
            path: excused.path.clone(),
            units: excused.units.clone(),
        })
        .collect()
}

/// The changed inputs that no new proof of this run reads by content (spec 3.10, PR 86 review round 2). Only a launch can
/// cover an input that the kept versions do not read, so an input stays uncovered when no launched unit read it.
pub(super) fn uncovered_inputs(
    uncovered: &[String],
    proven: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<String> {
    uncovered
        .iter()
        .filter(|path| !proven.values().any(|read| read.contains(path.as_str())))
        .cloned()
        .collect()
}

/// The paths of a list of inputs or outputs, in their order.
fn paths(entries: &[Input]) -> Vec<String> {
    entries.iter().map(|entry| entry.path.clone()).collect()
}

/// Why a changed run of a hooked suite starts no attribution pass (spec 3.1). The run and
/// `stoop explain` decide with the same checks, in the same order, and print the same text. The
/// run's last check, the suite lock, has no reason here: explain takes no lock, so it could never
/// print one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The run is forced to the full command: `STOOP_FULL`, a default branch, a verification run, or
    /// a configuration that is invalid or not independent.
    Forced,
    /// The whole command's proof still holds, so the run launches nothing.
    Unchanged,
    /// An option keeps the suite whole: `--no-record`, `--allow-network`, `--probe`, `--ignore` or
    /// `--ignore-env`.
    Options,
    /// `STOOP_OFF` turns tracing off, so the run is the full command without a trace.
    Off,
    /// The filter selects no unit.
    NoUnits,
    /// The roster cannot be recorded: an argument is not UTF-8, a unit name is not valid, or there
    /// are more units than a bundle holds.
    Unrecordable,
    /// No earlier run left a proof for the command.
    NoProof,
    /// The bundle's whole proof is missing, foreign, or depends on a socket.
    SocketProof,
    /// A changed environment requires the full command before unit proofs are refreshed.
    Environment,
    /// A CI job keeps the full command, and a CI reader never writes a suite.
    Ci,
    /// A descriptor inherited by the command can supply data that a file trace cannot see.
    Descriptor(fds::Inherited),
    /// Splitting is turned off by `enabled = false`, at the top level or on the suite.
    Disabled,
    /// The hook uses a form one unit cannot stand for: `{changed-inputs}`, or a list with a join.
    Form,
    /// A unit's text holds the separator of a joined placeholder.
    Join,
    /// The planned unit launch with its overlay exceeds the command-line fit bound.
    EnvFit,
    /// A unit's absolute path holds a newline, which a newline list cannot name.
    Line,
    /// The suite has no current record of an earlier full run.
    NoBundle,
    /// The suite directory cannot take a new entry, so a pass could not store its first proof.
    Unwritable,
    /// A unit of the roster already has a proof.
    Proven,
    /// The suite is disabled: a launch of an earlier pass broke an independence check, or its proofs were
    /// over budget. `stoop forget --units` clears the state (spec 3.6).
    SuiteDisabled,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Forced => "the run is forced to the full command",
            Self::Unchanged => "the whole command's proof still holds",
            Self::Options => {
                "--no-record, --allow-network, --probe, --ignore or --ignore-env keeps the full command"
            }
            Self::Off => "STOOP_OFF turns tracing off, so the run is the full command",
            Self::NoUnits => "the filter selects no unit",
            Self::Unrecordable => {
                "the roster cannot be recorded: an argument is not UTF-8, a unit name is not valid, or there are more than 4,096 units"
            }
            Self::NoProof => {
                "no earlier run left a proof for this command, so the first run is the full command"
            }
            Self::SocketProof => "the saved whole proof is missing, foreign, or depends on a socket",
            Self::Environment => "the environment changed since the last full run",
            Self::Ci => "CI is set, so the run keeps the full command",
            Self::Descriptor(inherited) => return write!(f, "{inherited}"),
            Self::Disabled => "splitting is turned off by enabled = false",
            Self::Form => {
                "the hook uses a form a single unit cannot stand for ({changed-inputs}, or a list with a join)"
            }
            Self::Join => "a unit's text contains the separator of a joined placeholder",
            Self::Line => "a unit's absolute path holds a newline, which a newline list cannot name",
            Self::EnvFit => super::engine::UNIT_ENV_FIT,
            Self::NoBundle => "the suite has no current record of an earlier full run",
            Self::Unwritable => "the suite store cannot take a new entry",
            Self::Proven => "a unit of the roster already has a proof",
            Self::SuiteDisabled => "the suite is disabled",
        })
    }
}

/// A hooked suite as one invocation names it: its roster as the filter and discovery give it, and
/// the record a pass would write for that roster, or the refusal that keeps the record from being
/// made.
pub(crate) struct Suite {
    /// The suite's ID, which names its bundle and its lock.
    pub(crate) id: String,
    /// The roster, in catalog order.
    pub(crate) units: Vec<String>,
    /// The record a pass would write for the roster, or the refusal that keeps it from being made.
    pub(crate) pending: Result<Pending, Refusal>,
}

/// Spec 3.1, checks 1 to 7: the decisions taken before the store is read or the lock is taken. The
/// run and `stoop explain` both call it, so they cannot disagree on these checks.
pub(crate) fn screen<'p>(
    cx: &RunCx<'_>,
    hook: &Hook,
    config: &Config,
    lookup: &Lookup,
    pending: Result<&'p Pending, Refusal>,
) -> Result<&'p Pending, Refusal> {
    // STOOP_OFF makes the run untraced before it looks at anything else. Explain names it first, even
    // when the whole command's proof still holds or the full form is forced.
    if run::env_switch("STOOP_OFF", true) {
        return Err(Refusal::Off);
    }
    // 1 and 2: a forced full run, and a whole-command proof that still holds.
    if cx.full_reason.is_some() {
        return Err(Refusal::Forced);
    }
    if lookup.hit_idx.is_some() {
        return Err(Refusal::Unchanged);
    }
    // A proof made under other recording options cannot authorize partial work.
    if lookup.why == "options changed"
        || lookup.proofs.first().is_some_and(|proof| {
            proof.allow_network != Some(cx.o.allow_network) || proof.ignore.is_none()
        })
    {
        return Err(Refusal::Options);
    }
    let pending = pending?;
    // 3: with no legacy proof at all, the first run is the full command.
    if lookup.proofs.is_empty() {
        return Err(Refusal::NoProof);
    }
    // 4 to 7: a CI job, an opted-out suite, and a roster that cannot be launched as units keep the full command.
    roster_screen(cx, hook, config, pending)?;
    Ok(pending)
}

/// Spec 3.1, checks 4 to 8. `screen` runs them for an attribution pass, and a learning run after its full command runs
/// them too (spec 3.10, completion), without the first-run gates that `screen` applies.
pub(crate) fn roster_screen(
    cx: &RunCx<'_>,
    hook: &Hook,
    config: &Config,
    pending: &Pending,
) -> Result<(), Refusal> {
    if policy::ci() {
        return Err(Refusal::Ci);
    }
    if let Some(inherited) = fds::inherited() {
        return Err(Refusal::Descriptor(inherited));
    }
    if config.splitting_disabled(&hook.original, cx.rel_cwd) {
        return Err(Refusal::Disabled);
    }
    if !expand::supported(hook) {
        return Err(Refusal::Form);
    }
    if !expand::expands(hook, pending.units(), cx.root, cx.cwd) {
        return Err(Refusal::Join);
    }
    if !expand::lines_fit(hook, pending.units(), cx.root, cx.cwd) {
        return Err(Refusal::Line);
    }
    Ok(())
}

/// The two lines `stoop explain` adds to a suite's decision (spec 4.16): the tracked counts, then
/// whether a changed run would start a pass, or the reason it would not. It reads the store and
/// takes no lock. Nothing is written, created or launched.
pub(crate) fn explain_lines(
    cx: &RunCx<'_>,
    config: &Config,
    lookup: &Lookup,
    suite: Option<&Suite>,
    store: &Path,
    key: &str,
) -> Option<Vec<String>> {
    let suite = suite?;
    let hook = cx.hook.as_ref()?;
    let decision = screen(
        cx,
        hook,
        config,
        lookup,
        suite.pending.as_ref().map_err(|refusal| *refusal),
    )
    .and_then(|pending| {
        bundle::probe_attribution(
            store,
            pending,
            key,
            &admission_proofs(cx.store, key),
            cx.root,
            &cx.runtime_hooks(&BTreeMap::new()),
        )?;
        if lookup.reason_code == "environment" {
            return Err(Refusal::Environment);
        }
        if !super::engine::singleton_fit(
            cx,
            pending,
            store,
            pending.units().iter().map(|unit| (unit.as_str(), &[][..])),
        ) {
            return Err(Refusal::EnvFit);
        }
        Ok(pending.units().len())
    });
    let residue_text = bundle::known_residue(store, &suite.id, key)
        .map(|(count, paths)| residue::line(count, &paths));
    let tracked = tracked(store, &suite.id, &suite.units, key);
    let decision = match decision {
        Ok(launches) => format!("stoop: would run an attribution pass: {launches} launches"),
        Err(Refusal::SuiteDisabled) => match bundle::disabled(store, &suite.id) {
            Some(label) => format!(
                "stoop: no attribution pass: suite {} disabled: {label}; run 'stoop forget --units {}' after fixing it",
                suite.id, suite.id
            ),
            None => format!("stoop: no attribution pass: {}", Refusal::SuiteDisabled),
        },
        Err(refusal) => format!("stoop: no attribution pass: {refusal}"),
    };
    Some(
        residue_text
            .into_iter()
            .chain([tracked, decision])
            .collect(),
    )
}

/// The tracked line `stoop explain` prints for a suite: its roster's units, the inputs their proofs name, and how many of
/// them hold a proof (spec 4.16). It reads the store and takes no lock.
pub(crate) fn tracked(store: &Path, id: &str, units: &[String], key: &str) -> String {
    let (inputs, proven) = bundle::counts(store, id, units, key);
    let total = units.len();
    format!(
        "stoop: tracked {total} units, {inputs} inputs; {proven} proven, {} without a proof (suite {id})",
        total - proven
    )
}

/// One line for the operator, unless `--quiet` asks for none.
fn say(quiet: bool, line: String) {
    if !quiet {
        eprintln!("{line}");
    }
}

/// Marks a unit as not launched and says why. Such a unit has no status, so the run has no verdict unless a launch fails
/// (spec 3.7). One line for the operator says why, unless `--quiet` asks for none.
///
/// Five branches reach this. The launch directory cannot be made when its name is already
/// taken or the suite directory refuses a new entry. The name comes from a counter that the bundle's writes share, and
/// I10 pins the taken-name case. The list files cannot be written into the directory this iteration has just made, so
/// only an I/O error reaches that branch. The arguments cannot be expanded only if `screen` had not run `expands` on
/// the same units, and it always has, so that branch is a guard for a later change to `screen`. A grouped trace failure
/// also cannot fall back to a plain launch. A traced command that never started is not launched either.
fn not_launched(ran: &mut Ran, quiet: bool, unit: &str, why: &dyn fmt::Display) {
    ran.unlaunched = true;
    say(quiet, format!("stoop: not launched for {unit}: {why}"));
}

/// The first nonzero status in catalog order, so a failing unit never stops the pass (spec 3.9).
fn keep(status: i32, unit: i32) -> i32 {
    if status == 0 {
        unit
    } else {
        status
    }
}

/// What a pass stores when it stops (spec 3.6): the suite's state, and whether the unit proofs it holds are kept.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Disabling {
    code: &'static str,
    label: String,
    keep_units: bool,
}

/// The state a pass stores when it stops. A breach disables the suite and keeps the unit proofs it holds. A pass
/// whose unit proofs exceed the budget disables it with none. A breach is why the pass stopped, so it takes
/// precedence over the budget.
fn disabling(stopped: Option<&Violation>, over_budget: bool) -> Option<Disabling> {
    match (stopped, over_budget) {
        (Some(violation), _) => Some(Disabling {
            code: violation.code(),
            label: violation.label(),
            keep_units: true,
        }),
        (None, true) => Some(Disabling {
            code: "over_budget",
            label: OVER_BUDGET.to_owned(),
            keep_units: false,
        }),
        (None, false) => None,
    }
}

/// The exit status of a run (spec 3.7). A failing launch is a verdict, so its status wins, even 125. Without one, the
/// run has no verdict when `no_verdict` holds, and it exits 125; otherwise it exits 0.
fn exit_status(failure: i32, no_verdict: bool) -> i32 {
    if failure != 0 {
        failure
    } else if no_verdict {
        125
    } else {
        0
    }
}

/// The store's unit folder, excluded from every launch's inputs (spec 4.7): its absolute path, and its
/// root-relative key when the store sits inside the root. Each is excluded by its literal text, so a
/// store name that the ignore-line parser would read as a comment, a glob or with trimmed spaces is still
/// its own folder. A pattern with a slash matches only that folder and what it holds, so a folder that
/// merely shares the store's name is still an input.
fn store_folders(root: &Path, store: &Path) -> Vec<String> {
    let folder = store.join("units").join("v1");
    let absolute = folder.to_string_lossy().into_owned();
    let key = to_key(root, &folder);
    if key == absolute {
        vec![absolute]
    } else {
        vec![absolute, key]
    }
}

/// The files one launch names (spec 3.7, 4.12). `changed` is the newline list of the unit's cwd-relative
/// path, which `STOOP_CHANGED_FILE` names and `{changed:file}` reads. `inputs` holds the launch's changed
/// inputs, which `STOOP_CHANGED_INPUTS_FILE` names. `others` holds the other list forms the hook names, once each.
struct Lists {
    changed: OsString,
    inputs: OsString,
    others: Vec<(FileMode, Base, OsString)>,
}

impl Lists {
    /// Writes the launch's files into its folder, and returns their paths.
    fn write(
        folder: &mut Scratch,
        root: &Path,
        cwd: &Path,
        members: &[String],
        forms: &[(FileMode, Base)],
        inputs: &OsStr,
    ) -> io::Result<Lists> {
        let changed = write_form(folder, root, cwd, members, FileMode::File, Base::Cwd)?;
        let mut others: Vec<(FileMode, Base, OsString)> = Vec::new();
        for &(mode, base) in forms {
            let named = (mode, base) == (FileMode::File, Base::Cwd);
            if named || others.iter().any(|(m, b, _)| *m == mode && *b == base) {
                continue;
            }
            let path = write_form(folder, root, cwd, members, mode, base)?;
            others.push((mode, base, path));
        }
        let inputs = folder
            .write("inputs", inputs.as_encoded_bytes())?
            .into_os_string();
        Ok(Lists {
            changed,
            inputs,
            others,
        })
    }

    /// The path of the list file a form reads.
    fn get(&self, mode: FileMode, base: Base) -> Option<OsString> {
        if (mode, base) == (FileMode::File, Base::Cwd) {
            return Some(self.changed.clone());
        }
        self.others
            .iter()
            .find(|(m, b, _)| *m == mode && *b == base)
            .map(|(_, _, path)| path.clone())
    }
}

/// Writes one list in a form into the launch's folder, and returns its path. The list holds one entry for each member, in
/// roster order (spec 4.12).
fn write_form(
    folder: &mut Scratch,
    root: &Path,
    cwd: &Path,
    members: &[String],
    mode: FileMode,
    base: Base,
) -> io::Result<OsString> {
    let mut bytes = Vec::new();
    for unit in members {
        bytes.extend(expand::list_bytes(root, cwd, unit, mode, base));
    }
    Ok(folder
        .write(expand::list_name(mode, base), &bytes)?
        .into_os_string())
}

#[cfg(test)]
mod shim_boundary_tests {
    use super::super::bundle::LaunchGuard;
    use super::{bound_env, unbound_hook_name, Bound};
    use crate::shim::Evidence;
    use crate::trace::Trace;
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    fn unit_hook_enumeration_refuses_without_full_environment_guard() {
        let trace = Trace {
            shim: Some(Evidence {
                enumerated: Some("enumerated through the fake hook"),
                ..Evidence::default()
            }),
            reads_full_environment: true,
            ..Trace::default()
        };
        for bound in [Bound::Named(BTreeSet::new()), Bound::All] {
            assert!(
                unbound_hook_name(&trace, &bound, &BTreeMap::new(), &[], &[]).is_some(),
                "a unit can enumerate runner variables missing from the guard"
            );
        }
    }

    #[test]
    fn unit_hook_names_respect_the_guard_boundary() {
        let none = Bound::Named(BTreeSet::new());
        let named = Bound::Named(BTreeSet::from([
            "GITHUB_UNSET".to_owned(),
            "GITHUB_FORCED".to_owned(),
            "STOOP_SHIM_HOME".to_owned(),
        ]));
        let all = Bound::All;
        type Case<'a> = (
            &'a str,
            Option<&'a str>,
            &'a Bound,
            &'a [&'a str],
            &'a [&'a str],
            &'a [&'a str],
            Option<&'a str>,
        );
        let cases: &[Case<'_>] = &[
            (
                "unbound",
                Some("GITHUB_DYNAMIC"),
                &none,
                &[],
                &[],
                &[],
                Some("GITHUB_DYNAMIC"),
            ),
            (
                "unset but named",
                Some("GITHUB_UNSET"),
                &named,
                &[],
                &[],
                &[],
                None,
            ),
            (
                "conservative all",
                Some("GITHUB_DYNAMIC"),
                &all,
                &[],
                &[],
                &[],
                None,
            ),
            (
                "unit environment",
                Some("GITHUB_DYNAMIC"),
                &none,
                &["GITHUB_DYNAMIC"],
                &[],
                &[],
                None,
            ),
            (
                "ignored",
                Some("GITHUB_DYNAMIC"),
                &none,
                &[],
                &["GITHUB_DYNAMIC"],
                &[],
                None,
            ),
            (
                "forced wins",
                Some("GITHUB_DYNAMIC"),
                &none,
                &[],
                &["GITHUB_DYNAMIC"],
                &["GITHUB_DYNAMIC"],
                Some("GITHUB_DYNAMIC"),
            ),
            (
                "forced and bound",
                Some("GITHUB_FORCED"),
                &named,
                &[],
                &["GITHUB_FORCED"],
                &["GITHUB_FORCED"],
                None,
            ),
            ("normal path", Some("PATH"), &none, &[], &[], &[], None),
            (
                "unit variable",
                Some("STOOP_CHANGED_INPUTS"),
                &none,
                &[],
                &[],
                &[],
                None,
            ),
            (
                "shim selector unbound",
                Some("STOOP_SHIM_HOME"),
                &none,
                &[],
                &[],
                &[],
                Some("STOOP_SHIM_HOME"),
            ),
            (
                "shim selector named",
                Some("STOOP_SHIM_HOME"),
                &named,
                &[],
                &[],
                &[],
                None,
            ),
            ("no shim", None, &none, &[], &[], &[], None),
        ];
        for &(label, name, bound, unit, ignored, forced, expected) in cases {
            let mut trace = Trace::default();
            if let Some(name) = name {
                trace.shim = Some(Evidence {
                    env: BTreeMap::from([(name.to_owned(), "read through the fake hook")]),
                    ..Evidence::default()
                });
            }
            let unit_env = unit
                .iter()
                .map(|name| ((*name).to_owned(), "value".to_owned()))
                .collect();
            let ignore_env = ignored
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>();
            let forced = forced
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>();
            let expected = expected.map(|name| {
                format!("runtime hook evidence: {name} was read through the fake hook, and the full command's proof does not name it")
            });
            assert_eq!(
                unbound_hook_name(&trace, bound, &unit_env, &ignore_env, &forced),
                expected,
                "{label}"
            );
        }
    }

    #[test]
    fn unset_bound_names_preserve_the_existing_guard_digest() {
        let env = BTreeMap::from([
            ("HOME".to_owned(), "home".to_owned()),
            ("GITHUB_BOUND".to_owned(), "present".to_owned()),
            ("GITHUB_IGNORED".to_owned(), "ignored".to_owned()),
        ]);
        let reasons = BTreeSet::from(["GITHUB_BOUND".to_owned(), "GITHUB_UNSET".to_owned()]);
        let previously_current: BTreeSet<_> = reasons
            .iter()
            .filter(|name| env.contains_key(*name))
            .cloned()
            .collect();
        let old_env = env
            .iter()
            .filter(|(name, _)| {
                !crate::env_relevance::requires_mention(name) || previously_current.contains(*name)
            })
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        let bound = Bound::Named(reasons);
        let guard = |env| LaunchGuard {
            env,
            env_excluded: vec!["EXCLUDED".to_owned()],
            ignore: vec!["ignored".to_owned()],
            unit_env: None,
        };
        assert_eq!(
            guard(old_env).digest(),
            guard(bound_env(&env, &bound)).digest()
        );
        assert_eq!(bound_env(&env, &Bound::All), env);
        let mut appeared = env.clone();
        appeared.insert("GITHUB_UNSET".to_owned(), "now set".to_owned());
        assert_ne!(
            guard(bound_env(&env, &bound)).digest(),
            guard(bound_env(&appeared, &bound)).digest()
        );
    }

    #[test]
    fn whole_proof_reasons_bind_unset_names_and_missing_relevance_binds_all() {
        use crate::env_relevance::{mention_hash, EnvRelevance};
        use crate::proof::{Proof, Store};
        use crate::run::{Opts, RunCx};

        let root = std::env::temp_dir().join("stoop-unit-hook-boundary");
        let rel = String::new();
        let scope = None;
        let full_reason = None;
        let salt = None;
        let store = Store::new(root.join(".stoop"));
        let options = Opts::default();
        let hook = None;
        let cx = RunCx {
            o: &options,
            cwd: &root,
            root: &root,
            rel_cwd: &rel,
            scope: &scope,
            store: &store,
            hook: &hook,
            full_reason: &full_reason,
            max_age: 0,
            bypass: false,
            explain: false,
            observe_runners: true,
            env_now: BTreeMap::new(),
            env_excluded: vec![],
            env_learned: vec![],
            salt: &salt,
            remote: None,
        };
        let mut proof: Proof = serde_json::from_value(serde_json::json!({
            "created": 1, "argv": [], "env": {}, "inputs": [], "ignore": []
        }))
        .unwrap();
        proof.env_relevance = Some(EnvRelevance {
            reasons: BTreeMap::from([(
                "GITHUB_UNSET".to_owned(),
                "read through a hook".to_owned(),
            )]),
            complete: true,
            mention_hash: mention_hash(" "),
            write_targets: Some(vec![]),
            ..EnvRelevance::default()
        });
        let comparison = crate::run::relevant_environment(&cx, &proof).unwrap();
        assert_eq!(
            comparison.current,
            BTreeMap::from([("GITHUB_UNSET".to_owned(), crate::run::ENV_UNSET.to_owned())])
        );
        assert!(comparison.reasons.contains_key("GITHUB_UNSET"));
        let bound = super::bound_names(&cx, std::slice::from_ref(&proof));
        assert!(matches!(&bound, Bound::Named(names) if names.contains("GITHUB_UNSET")));

        let trace = Trace {
            shim: Some(Evidence {
                env: BTreeMap::from([("GITHUB_UNSET".to_owned(), "read through the fake hook")]),
                ..Evidence::default()
            }),
            ..Trace::default()
        };
        assert_eq!(
            unbound_hook_name(&trace, &bound, &BTreeMap::new(), &[], &[]),
            None
        );
        proof.env_relevance = None;
        assert!(matches!(super::bound_names(&cx, &[proof]), Bound::All));
    }
}

#[cfg(all(test, unix))]
mod tests {

    #[test]
    fn unit_env_admitted_pass_checks_fit_after_locked_admission() {
        let stage = std::cell::Cell::new(0);
        let probe_was_eligible = stage.get() != 0;
        assert!(!probe_was_eligible);
        let admitted = {
            stage.set(1);
            "pass"
        };
        let result = super::fit_admitted(admitted, || {
            assert_eq!(stage.get(), 1, "fit must follow admission");
            stage.set(2);
            false
        });
        assert_eq!(result, Err("pass"));
        assert_eq!(stage.get(), 2, "an admitted pass must always check fit");
    }
    use super::super::independence::unit_evidence;
    use super::super::independence::Violation;
    use super::super::independence::{Named, Roster, Written};
    use super::super::launch::{self, Observed, Verdict};
    use super::{
        budget_refused, disabling, exit_status, grouped_trace_failure, no_verdict, not_launched,
        record_untraced, unrecorded_message, unverified_member, Disabling, Ran,
    };
    use crate::ignore::Ignore;
    use crate::trace::{Touch, Trace};
    use std::collections::BTreeSet;
    use std::fs;
    use std::io;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    #[test]
    fn admission_proofs_refuse_unsafe_files_without_blocking() {
        use crate::proof::{Proof, Store};
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
        use std::sync::mpsc;
        use std::time::Duration;

        let root =
            std::env::temp_dir().join(format!("stoop-admission-unsafe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let store = Store::new(root.clone());
        let proof: Proof = serde_json::from_value(serde_json::json!({
            "created": 1, "argv": [], "env": {}, "inputs": [],
            "ignore": [], "allow_network": false
        }))
        .unwrap();
        store.save("k", proof).unwrap();
        assert_eq!(super::admission_proofs(&store, "k").len(), 1);
        let path = root.join("proofs/k.json");
        let target = root.join("valid.json");
        fs::rename(&path, &target).unwrap();
        symlink(&target, &path).unwrap();
        assert_eq!(store.load("k").len(), 1);
        assert!(
            super::admission_proofs(&store, "k").is_empty(),
            "admission followed a linked proof file"
        );

        fs::remove_file(&path).unwrap();
        let fifo = CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let (send, receive) = mpsc::sync_channel(1);
        let thread_root = root.clone();
        let worker = std::thread::spawn(move || {
            let store = Store::new(thread_root);
            let _ = send.send(super::admission_proofs(&store, "k").is_empty());
        });
        let result = receive.recv_timeout(Duration::from_secs(1));
        let _ = fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path);
        assert_eq!(
            result,
            Ok(true),
            "admission read blocked on a FIFO proof or accepted it"
        );
        worker.join().unwrap();
        assert!(fs::symlink_metadata(&path).unwrap().file_type().is_fifo());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn options_changed_miss_starts_no_subset() {
        use crate::proof::Store;
        use crate::run::{Lookup, Opts, RunCx};
        use std::collections::BTreeMap;
        let root = PathBuf::from(".");
        let rel = String::new();
        let scope = None;
        let full_reason = None;
        let salt = None;
        let store = Store::new(root.join(".stoop"));
        let options = Opts::default();
        let hook = Some(super::Hook {
            original: vec![],
            argv: vec![],
            removed: vec![],
            spans: vec![],
            placeholders: vec![],
            shell_env_code: false,
            placeholder: String::new(),
        });
        let cx = RunCx {
            o: &options,
            cwd: &root,
            root: &root,
            rel_cwd: &rel,
            scope: &scope,
            store: &store,
            hook: &hook,
            full_reason: &full_reason,
            max_age: 0,
            bypass: false,
            explain: false,
            observe_runners: true,
            env_now: BTreeMap::new(),
            env_excluded: vec![],
            env_learned: vec![],
            salt: &salt,
            remote: None,
        };
        let mut lookup = Lookup {
            proofs: vec![],
            hit_idx: None,
            why: "options changed".into(),
            reason_code: "options",
            first_changed_input: None,
            seen: Default::default(),
            restore: None,
            ignore_patterns: None,
            ignore_error: None,
            store_error: None,
            t0: std::time::Instant::now(),
        };
        let decision = super::screen(
            &cx,
            hook.as_ref().unwrap(),
            &super::Config::default(),
            &lookup,
            Err(super::Refusal::NoProof),
        );
        assert!(
            matches!(decision, Err(super::Refusal::Options)),
            "options-changed miss admitted a subset"
        );
        lookup.why = "provenance changed".into();
        lookup.proofs.push(
            serde_json::from_value(serde_json::json!({
                "created": 1, "argv": [], "env": {}, "inputs": [], "ignore": []
            }))
            .unwrap(),
        );
        let decision = super::screen(
            &cx,
            hook.as_ref().unwrap(),
            &super::Config::default(),
            &lookup,
            Err(super::Refusal::NoProof),
        );
        assert!(
            matches!(decision, Err(super::Refusal::Options)),
            "legacy proof admitted a subset behind another miss"
        );
        lookup.proofs.clear();
        lookup.proofs.push(
            serde_json::from_value(serde_json::json!({
                "created": 1, "argv": [], "env": {}, "inputs": [], "allow_network": false
            }))
            .unwrap(),
        );
        let decision = super::screen(
            &cx,
            hook.as_ref().unwrap(),
            &super::Config::default(),
            &lookup,
            Err(super::Refusal::NoProof),
        );
        assert!(
            matches!(decision, Err(super::Refusal::Options)),
            "proof without ignore rules admitted a subset"
        );
    }

    #[test]
    fn a_unit_env_is_restored_exactly_after_a_launch() {
        use std::collections::BTreeMap;
        use std::ffi::{CString, OsString};
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        use std::os::unix::process::CommandExt;

        const CHILD: &str = "STOOP_UENV_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let path = std::env::current_exe().unwrap();
            let executable = CString::new(path.as_os_str().as_bytes()).unwrap();
            let argv = [
                executable.clone(),
                CString::new("--exact").unwrap(),
                CString::new(
                    "run::units::attribution::tests::a_unit_env_is_restored_exactly_after_a_launch",
                )
                .unwrap(),
            ];
            let mut env: Vec<CString> = std::env::vars_os()
                .filter(|(name, _)| name != CHILD && name != "UENV_TEST_DUP")
                .map(|(name, value)| {
                    let mut row = name.into_vec();
                    row.push(b'=');
                    row.extend(value.into_vec());
                    CString::new(row).unwrap()
                })
                .collect();
            env.extend([
                CString::new(format!("{CHILD}=1")).unwrap(),
                CString::new("UENV_TEST_DUP=first").unwrap(),
                CString::new("UENV_TEST_DUP=second").unwrap(),
            ]);
            let argv_ptrs: Vec<usize> = argv
                .iter()
                .map(|word| word.as_ptr() as usize)
                .chain(std::iter::once(0))
                .collect();
            let env_ptrs: Vec<usize> = env
                .iter()
                .map(|row| row.as_ptr() as usize)
                .chain(std::iter::once(0))
                .collect();
            let mut child = std::process::Command::new(path);
            unsafe {
                child.pre_exec(move || {
                    let _keep_alive = (&argv, &env);
                    libc::execve(
                        executable.as_ptr(),
                        argv_ptrs.as_ptr().cast(),
                        env_ptrs.as_ptr().cast(),
                    );
                    Err(io::Error::last_os_error())
                });
            }
            let out = child.output().unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                String::from_utf8_lossy(&out.stdout).contains("1 passed"),
                "{}",
                String::from_utf8_lossy(&out.stdout)
            );
            return;
        }
        let raw = OsString::from_vec(vec![b'b', 0xff, b'x']);
        std::env::set_var("UENV_TEST_PRESENT", "before");
        std::env::remove_var("UENV_TEST_MISSING");
        std::env::set_var("UENV_TEST_RAW", &raw);
        let before = super::super::engine::raw_environment().unwrap();
        let duplicates: Vec<_> = before
            .split(|byte| *byte == 0)
            .filter(|row| row.starts_with(b"UENV_TEST_DUP="))
            .collect();
        assert_eq!(
            duplicates,
            [b"UENV_TEST_DUP=first".as_slice(), b"UENV_TEST_DUP=second"]
        );
        let overlay = BTreeMap::from([
            ("UENV_TEST_PRESENT".into(), "after".into()),
            ("UENV_TEST_MISSING".into(), "added".into()),
            ("UENV_TEST_RAW".into(), "utf8".into()),
            ("UENV_TEST_DUP".into(), "override".into()),
        ]);
        {
            let _guard = super::ScopedEnv::apply(&overlay);
            let during = super::super::engine::raw_environment().unwrap();
            let duplicates: Vec<_> = during
                .split(|byte| *byte == 0)
                .filter(|row| row.starts_with(b"UENV_TEST_DUP="))
                .collect();
            assert_eq!(
                duplicates,
                [
                    b"UENV_TEST_DUP=override".as_slice(),
                    b"UENV_TEST_DUP=second"
                ]
            );
            let argv = [
                OsString::from("/bin/sh"),
                OsString::from("-c"),
                OsString::from(
                    "test \"$UENV_TEST_PRESENT\" = after && test \"$UENV_TEST_MISSING\" = added && test \"$UENV_TEST_RAW\" = utf8",
                ),
            ];
            assert_eq!(crate::run::plain(&argv, &[]), 0);
        }
        assert_eq!(std::env::var_os("UENV_TEST_PRESENT"), Some("before".into()));
        assert_eq!(std::env::var_os("UENV_TEST_MISSING"), None);
        assert_eq!(std::env::var_os("UENV_TEST_RAW"), Some(raw.clone()));
        assert_eq!(super::super::engine::raw_environment().unwrap(), before);
        let unwound = std::panic::catch_unwind(|| {
            let _guard = super::ScopedEnv::apply(&overlay);
            panic!("exercise unwind");
        });
        assert!(unwound.is_err());
        assert_eq!(std::env::var_os("UENV_TEST_PRESENT"), Some("before".into()));
        assert_eq!(std::env::var_os("UENV_TEST_MISSING"), None);
        assert_eq!(std::env::var_os("UENV_TEST_RAW"), Some(raw));
        assert_eq!(super::super::engine::raw_environment().unwrap(), before);
    }

    const READ: Touch = Touch {
        listed: false,
        read: true,
        content: true,
    };
    const STAT: Touch = Touch {
        listed: false,
        read: true,
        content: false,
    };

    fn trace(entries: &[(PathBuf, Touch)]) -> Trace {
        let mut trace = Trace::default();
        for (path, touch) in entries {
            trace.touched.insert(path.clone(), *touch);
        }
        trace
    }

    /// A root with `tests/a.t`, `tests/b.t`, a directory link `alias` to `tests`, and a file link
    /// `link.t` to `tests/a.t`.
    fn tree(name: &str) -> (PathBuf, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("stoop-evidence-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("tests")).unwrap();
        fs::write(dir.join("tests/a.t"), b"a").unwrap();
        fs::write(dir.join("tests/b.t"), b"b").unwrap();
        symlink(dir.join("tests"), dir.join("alias")).unwrap();
        symlink(dir.join("tests/a.t"), dir.join("link.t")).unwrap();
        let real = fs::canonicalize(&dir).unwrap();
        (dir, real)
    }

    #[test]
    fn a_content_read_of_the_units_own_name_is_evidence() {
        let (dir, real) = tree("lexical");
        let trace = trace(&[(dir.join("tests/a.t"), READ)]);
        assert!(unit_evidence(&dir, &real, &trace, "tests/a.t"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_read_through_a_symlinked_directory_is_evidence() {
        let (dir, real) = tree("parent");
        let trace = trace(&[(dir.join("alias/a.t"), READ)]);
        assert!(unit_evidence(&dir, &real, &trace, "tests/a.t"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_read_through_a_symlinked_file_name_is_not_evidence() {
        let (dir, real) = tree("leaf");
        let trace = trace(&[(dir.join("link.t"), READ)]);
        assert!(!unit_evidence(&dir, &real, &trace, "tests/a.t"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_stat_is_never_evidence() {
        let (dir, real) = tree("stat");
        let trace = trace(&[(dir.join("tests/a.t"), STAT)]);
        assert!(!unit_evidence(&dir, &real, &trace, "tests/a.t"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_content_read_of_another_file_is_not_evidence() {
        let (dir, real) = tree("other");
        let trace = trace(&[(dir.join("tests/b.t"), READ), (dir.join("src.src"), READ)]);
        assert!(!unit_evidence(&dir, &real, &trace, "tests/a.t"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_over_budget_pass_disables_the_suite_and_keeps_no_unit() {
        assert_eq!(
            disabling(None, true),
            Some(Disabling {
                code: "over_budget",
                label: "unit proofs exceed 8 MiB".to_owned(),
                keep_units: false,
            })
        );
    }

    #[test]
    fn a_pass_with_no_breach_and_no_overflow_stores_no_state() {
        assert_eq!(disabling(None, false), None);
    }

    #[test]
    fn a_breach_keeps_its_units_and_takes_precedence_over_an_overflow() {
        let breach = Violation::WroteUnit {
            writer: "tests/a.t".to_owned(),
            unit: "tests/b.t".to_owned(),
        };
        let expected = Some(Disabling {
            code: "wrote_unit",
            label: "tests/a.t wrote tests/b.t".to_owned(),
            keep_units: true,
        });
        assert_eq!(disabling(Some(&breach), false), expected.clone());
        assert_eq!(disabling(Some(&breach), true), expected);
    }

    #[test]
    fn a_failing_launch_keeps_its_status_after_a_unit_was_not_launched() {
        assert_eq!(exit_status(1, true), 1);
        assert_eq!(exit_status(2, true), 2);
        assert_eq!(exit_status(1, false), 1);
        // A failing launch that itself exits 125 keeps 125 as its own status.
        assert_eq!(exit_status(125, true), 125);
    }

    fn assert_group_not_launched(why: &dyn std::fmt::Display) {
        let mut ran = Ran::default();
        not_launched(&mut ran, true, "a (+1 more)", why);
        assert!(ran.proven.is_empty());
        assert!(!ran.grouped_untraced);
        assert_eq!(exit_status(ran.status, no_verdict(&ran, false)), 125);
    }

    #[test]
    fn a_group_scratch_creation_failure_has_no_verdict() {
        assert_group_not_launched(&io::Error::from(io::ErrorKind::PermissionDenied));
    }

    #[test]
    fn a_group_list_write_failure_has_no_verdict() {
        assert_group_not_launched(&io::Error::from(io::ErrorKind::WriteZero));
    }

    #[test]
    fn a_group_expansion_failure_has_no_verdict() {
        assert_group_not_launched(&"its arguments cannot be expanded");
    }

    fn missing_member_preempts_later_judgments(name: &str, fail_root_guard: bool) {
        let (dir, real) = tree(name);
        let members = vec!["tests/a.t".to_owned(), "tests/b.t".to_owned()];
        let roster = Roster::new(&members);
        let mut observed_trace = trace(&[(dir.join("tests/a.t"), READ)]);
        observed_trace.unsound.push("unrecordable trace".to_owned());
        if fail_root_guard {
            observed_trace.touched.insert(
                dir.clone(),
                Touch {
                    listed: true,
                    read: true,
                    content: false,
                },
            );
        }
        let ignore = Ignore::new(&[], None, &[]);
        let observed = Observed::of(&observed_trace, &dir, &real, &ignore);
        let mut written = Written::default();
        written.add(
            &BTreeSet::from(["tests/a.t".to_owned()]),
            &["tests/c.t".to_owned()],
        );
        let named = Named::default();
        let before = if fail_root_guard {
            Err(io::Error::other("root listing unavailable"))
        } else {
            Ok(BTreeSet::new())
        };
        let context = launch::Context {
            root: &dir,
            real_root: &real,
            ignore: &ignore,
            roster: &roster,
            members: &members,
            written: &written,
            named: &named,
            root_before: &before,
        };
        assert!(matches!(
            launch::judge(&context, &observed_trace, &observed),
            Verdict::Coupled(Violation::NeverRan { unit }) if unit == "tests/b.t"
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_missing_group_member_preempts_root_guard_refusal() {
        missing_member_preempts_later_judgments("missing-root-guard", true);
    }

    #[test]
    fn a_missing_group_member_preempts_assembly_read_written_and_budget() {
        missing_member_preempts_later_judgments("missing-assembly", false);
    }

    fn floor_judgment(name: &str, make_trace: impl FnOnce(&std::path::Path) -> Trace) -> Verdict {
        let (dir, real) = tree(name);
        let members = vec!["tests/a.t".to_owned()];
        let roster = Roster::new(&["tests/a.t".to_owned(), "tests/b.t".to_owned()]);
        let trace = make_trace(&dir);
        let ignore = Ignore::new(&[], None, &[]);
        let observed = Observed::of(&trace, &dir, &real, &ignore);
        let written = Written::default();
        let named = Named::default();
        let before = Ok(BTreeSet::new());
        let context = launch::Context {
            root: &dir,
            real_root: &real,
            ignore: &ignore,
            roster: &roster,
            members: &members,
            written: &written,
            named: &named,
            root_before: &before,
        };
        let verdict = launch::judge(&context, &trace, &observed);
        fs::remove_dir_all(dir).unwrap();
        verdict
    }

    #[test]
    fn a_coupling_preempts_a_unit_refusal() {
        let verdict = floor_judgment("floor-coupling", |dir| {
            let mut trace = trace(&[(dir.join("tests/a.t"), READ), (dir.join("tests/b.t"), READ)]);
            trace.unit_refusals.push("unit refusal".to_owned());
            trace
        });
        assert!(matches!(
            verdict,
            Verdict::Coupled(Violation::ReadUnit { unit, .. }) if unit == "tests/b.t"
        ));
    }

    #[test]
    fn never_ran_preempts_a_unit_refusal() {
        let verdict = floor_judgment("floor-never-ran", |_| {
            let mut trace = Trace::default();
            trace.unit_refusals.push("unit refusal".to_owned());
            trace
        });
        assert!(matches!(
            verdict,
            Verdict::Coupled(Violation::NeverRan { unit }) if unit == "tests/a.t"
        ));
    }

    #[test]
    fn a_skipped_outside_appeared_observation_is_not_recorded() {
        for (name, route_physical, unknown) in [
            ("floor-appeared-route", false, false),
            ("floor-appeared-unknown", true, true),
        ] {
            let verdict = floor_judgment(name, |dir| {
                let outside = PathBuf::from("/stoop-floor-absent-appeared");
                let mut trace = trace(&[(dir.join("tests/a.t"), READ), (outside.clone(), STAT)]);
                trace.seen = Some(std::collections::HashMap::from([(
                    outside,
                    crate::trace::identity::Observation {
                        seen: crate::trace::identity::Seen::Absent,
                        route_physical,
                        appeared: true,
                    },
                )]));
                trace.footprint.unknown = unknown;
                trace
            });
            assert!(matches!(verdict, Verdict::Unrecorded(_)), "{name}");
        }
    }

    #[test]
    fn an_ignored_or_output_appeared_observation_does_not_refuse() {
        for (name, path, output) in [
            ("floor-appeared-ignored", "/tmp/stoop-floor-appeared", false),
            (
                "floor-appeared-output",
                "/stoop-floor-output-appeared",
                true,
            ),
        ] {
            let verdict = floor_judgment(name, |dir| {
                let outside = PathBuf::from(path);
                let mut trace = trace(&[(dir.join("tests/a.t"), READ), (outside.clone(), STAT)]);
                trace.seen = Some(std::collections::HashMap::from([(
                    outside.clone(),
                    crate::trace::identity::Observation {
                        seen: crate::trace::identity::Seen::Absent,
                        route_physical: false,
                        appeared: true,
                    },
                )]));
                if output {
                    trace.written.insert(outside);
                }
                trace
            });
            assert!(matches!(verdict, Verdict::Proven { .. }), "{name}");
        }
    }

    #[test]
    fn a_grouped_final_stop_does_not_mask_a_missing_member() {
        let ran = Ran {
            stopped: Some((
                0,
                Violation::ReadUnit {
                    reader: "tests/a.t (+1 more)".to_owned(),
                    unit: "tests/c.t".to_owned(),
                },
            )),
            unverified: Some("tests/b.t".to_owned()),
            ..Ran::default()
        };
        let stopped_early = matches!(&ran.stopped, Some((index, _)) if index + 1 < 1);
        assert!(!stopped_early);
        assert_eq!(
            exit_status(ran.status, no_verdict(&ran, stopped_early)),
            125
        );
    }

    fn assert_group_trace_error(error: io::Error) {
        let mut ran = Ran::default();
        assert!(grouped_trace_failure(
            &mut ran,
            true,
            true,
            "a (+1 more)",
            &error
        ));
        assert!(ran.unlaunched);
        assert!(ran.grouped_untraced);
        assert!(ran.proven.is_empty());
        assert_eq!(ran.over_budget, 0);
        assert!(ran.stopped.is_none());
        assert_eq!(exit_status(ran.status, no_verdict(&ran, false)), 125);
    }

    #[test]
    fn a_grouped_eagain_tracer_error_has_no_verdict() {
        assert_group_trace_error(io::Error::from_raw_os_error(libc::EAGAIN));
    }

    #[test]
    fn a_grouped_e2big_tracer_error_has_no_verdict() {
        // A returned error only: Linux execvp errors inside the traced child instead produce status 127.
        assert_group_trace_error(io::Error::from_raw_os_error(libc::E2BIG));
    }

    #[test]
    fn a_grouped_unsupported_tracer_has_no_verdict() {
        assert_group_trace_error(io::Error::from(io::ErrorKind::Unsupported));
    }

    #[test]
    fn a_grouped_other_tracer_error_has_no_verdict() {
        assert_group_trace_error(io::Error::from(io::ErrorKind::PermissionDenied));
    }

    #[test]
    fn singleton_tracer_errors_keep_the_plain_fallback_but_not_its_success() {
        let mut ran = Ran::default();
        assert!(!grouped_trace_failure(
            &mut ran,
            false,
            true,
            "a",
            &io::Error::from(io::ErrorKind::Unsupported)
        ));
        assert!(!ran.unlaunched);
        assert!(!ran.grouped_untraced);
        assert!(!no_verdict(&ran, false));
        // The plain run exits 0 with no member evidence, so the run has no verdict (decision A).
        record_untraced(&mut ran, 0, "a");
        assert!(no_verdict(&ran, false));
    }

    #[test]
    fn an_untraced_launch_that_exits_zero_is_no_verdict_and_exits_125() {
        let mut ran = Ran::default();
        record_untraced(&mut ran, 0, "tests/a.t");
        assert_eq!(exit_status(ran.status, no_verdict(&ran, false)), 125);
    }

    #[test]
    fn an_untraced_launch_that_fails_keeps_its_status_and_no_untraced_mark() {
        let mut ran = Ran::default();
        record_untraced(&mut ran, 1, "tests/a.t");
        assert!(ran.untraced_success.is_none());
        ran.status = 1;
        assert_eq!(exit_status(ran.status, no_verdict(&ran, false)), 1);
    }

    #[test]
    fn a_later_failure_keeps_its_status_over_an_untraced_success() {
        let mut ran = Ran::default();
        record_untraced(&mut ran, 0, "tests/a.t");
        ran.status = 2;
        assert_eq!(exit_status(ran.status, no_verdict(&ran, false)), 2);
    }

    #[test]
    fn a_last_singleton_without_its_own_read_on_exit_zero_is_unverified() {
        let members = ["tests/a.t".to_owned()];
        assert_eq!(
            unverified_member(false, true, 0, &members, &BTreeSet::new()),
            Some("tests/a.t".to_owned())
        );
    }

    #[test]
    fn a_last_singleton_with_its_own_read_on_exit_zero_is_verified() {
        let members = ["tests/a.t".to_owned()];
        let content = BTreeSet::from(["tests/a.t".to_owned()]);
        assert_eq!(unverified_member(false, true, 0, &members, &content), None);
    }

    #[test]
    fn a_non_last_singleton_without_its_own_read_is_left_to_its_stop() {
        let members = ["tests/a.t".to_owned()];
        assert_eq!(
            unverified_member(false, false, 0, &members, &BTreeSet::new()),
            None
        );
    }

    #[test]
    fn a_grouped_launch_names_its_first_member_without_a_read_wherever_it_is() {
        let members = ["tests/a.t".to_owned(), "tests/b.t".to_owned()];
        let content = BTreeSet::from(["tests/a.t".to_owned()]);
        assert_eq!(
            unverified_member(true, false, 0, &members, &content),
            Some("tests/b.t".to_owned())
        );
    }

    #[test]
    fn a_nonzero_launch_is_never_unverified() {
        let members = ["tests/a.t".to_owned()];
        assert_eq!(
            unverified_member(false, true, 1, &members, &BTreeSet::new()),
            None
        );
        assert_eq!(
            unverified_member(true, true, 2, &members, &BTreeSet::new()),
            None
        );
    }

    #[test]
    fn a_stat_of_the_own_file_is_not_a_read_for_the_last_singleton() {
        let (dir, real) = tree("stat-last");
        let observed_trace = trace(&[(dir.join("tests/a.t"), STAT)]);
        let ignore = Ignore::new(&[], None, &[]);
        let observed = Observed::of(&observed_trace, &dir, &real, &ignore);
        let members = ["tests/a.t".to_owned()];
        assert_eq!(
            unverified_member(false, true, 0, &members, &observed.content),
            Some("tests/a.t".to_owned())
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn grouped_budget_refusal_has_no_verdict_and_no_recorded_proof() {
        let mut ran = Ran::default();
        budget_refused(&mut ran, true);
        assert_eq!(ran.over_budget, 1);
        assert!(ran.proven.is_empty());
        assert_eq!(exit_status(ran.status, no_verdict(&ran, false)), 125);
        assert_eq!(disabling(None, true).unwrap().code, "over_budget");
    }

    #[test]
    fn singleton_budget_refusal_keeps_the_existing_verdict() {
        let mut ran = Ran::default();
        budget_refused(&mut ran, false);
        assert_eq!(ran.over_budget, 1);
        assert!(!no_verdict(&ran, false));
    }

    #[test]
    fn split_launch_hook_refusals_obey_path_redaction() {
        let why = "runtime hook evidence: the fake hook reported lost evidence (customer-secret)";
        let visible = unrecorded_message("unit", why, false);
        assert!(visible.contains("customer-secret"), "{visible}");
        let hidden = unrecorded_message("unit", why, true);
        assert_eq!(
            hidden,
            "stoop: not recorded for unit: runtime hook evidence: [details redacted]"
        );
        assert!(!hidden.contains("customer-secret"));
    }

    #[test]
    fn a_run_with_no_failure_has_no_verdict_when_a_unit_was_not_launched_or_it_stopped() {
        assert_eq!(exit_status(0, false), 0);
        assert_eq!(exit_status(0, true), 125);
    }
}

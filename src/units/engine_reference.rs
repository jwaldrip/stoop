#![allow(dead_code)]
use super::*;

// This is main's reference judge for trees without misses. The additional miss checks below
// apply the new outside-lookup rule so the oracle compares both implementations on that rule.

fn reference_miss_reason(root: &Path, path: &str) -> Option<String> {
    match fs::symlink_metadata(from_key(root, path)) {
        Ok(_) => Some(format!("{} appeared outside the repository", safe(path))),
        Err(error) if crate::oid_attrs::is_absent(&error) => None,
        Err(_) => Some(format!(
            "could not verify {} was absent outside the repository",
            safe(path)
        )),
    }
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
    let current = Current::of(cx.root, &checked(cx, view));
    let affected = analyse(cx, view, &current);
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
    let problem = cx
        .roster
        .iter()
        .flat_map(|unit| view.units.get(unit).into_iter().flatten())
        .flat_map(|version| version.misses.iter())
        .map(|&index| view.table[index as usize].path.as_str())
        .filter_map(|path| reference_miss_reason(cx.root, path).map(|reason| (path, reason)))
        .min_by(|(a, _), (b, _)| a.cmp(b));
    if let Some((_, reason)) = problem {
        return verdict(Decision::Full(Some(reason)), shown, clean);
    }
    if let Some(path) = global_change(cx, view, proof, &current) {
        return verdict(
            Decision::Full(Some(format!(
                "{} changed and every unit reads it",
                safe(&path)
            ))),
            shown,
            clean,
        );
    }
    if let Some(reason) = output_missing(cx, view, proof) {
        return verdict(Decision::Full(Some(reason)), shown, clean);
    }
    // E17 and E18 (spec 3.10, PR 86 review round 2, option B): a changed input that only units which left the roster read
    // has no reader that a launch of this run could check. The full command decides it, before any launch.
    if let Some(path) = departed_only_change(cx, view, proof, &affected) {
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
            if matches!(
                input.id.as_str(),
                crate::input::SOCKET_ABSENT | crate::input::SOCKET_ROOT
            ) {
                return !current.holds(input);
            }
            let held = if let Some(id) = current.id(input) {
                id == input.id
            } else {
                identify(
                    &from_key(cx.root, &input.path),
                    false,
                    input.id.starts_with("dl:"),
                )
                .as_deref()
                    == Some(input.id.as_str())
            };
            !held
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
            let appeared = match current.id(input) {
                Some(id) => id != "a",
                None => {
                    identify(&from_key(cx.root, &input.path), true, false).as_deref() != Some("a")
                }
            };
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
    let now = Current::of(cx.root, &dirs);
    if let Some(input) = dirs.iter().find(|input| !now.holds(input)) {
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
    // A unit's version usually reads its own file, so `current` holds that file's identity already. Only the rest is
    // identified here.
    let unseen: Vec<&Input> = owns
        .iter()
        .copied()
        .filter(|input| current.id(input).is_none())
        .collect();
    let fresh = Current::of(cx.root, &unseen);
    if let Some(input) = owns.iter().find(|input| {
        let id = current.id(input).or_else(|| fresh.id(input));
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
    let excused = match listings_change(cx, view, &current, proof, &affected) {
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
    if let Some(path) = absent_reader_change(cx, view, proof) {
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
    let uncovered = uncovered_changes(cx, view, &current, proof);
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
    let current = Current::of(cx.root, &checked(cx, view));
    let mut units: Vec<String> = analyse(cx, view, &current)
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
    let mut inexact = inexact_only(cx, view, &current).peekable();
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
    let current = Current::of(cx.root, &checked(cx, view));
    bundle::versions_hold_current_unit_env(
        cx.unit_env_digest.as_deref(),
        view.units
            .values()
            .flatten()
            .map(|version| version.unit_env.as_deref()),
    ) && analyse(cx, view, &current).is_empty()
        && inexact_only(cx, view, &current).next().is_none()
}

/// Units with a valid inexact version, but no valid exact version, in roster order.
fn inexact_only<'a>(
    cx: &'a Judged<'_>,
    view: &'a View,
    current: &'a Current,
) -> impl Iterator<Item = &'a String> + 'a {
    cx.roster.iter().filter(|unit| {
        view.units.get(*unit).is_some_and(|versions| {
            let valid =
                |version: &Version| version_reasons(cx, view, current, version).0.is_empty();
            versions.iter().any(|version| !version.exact)
                && !versions.iter().filter(|version| version.exact).any(valid)
                && versions.iter().filter(|version| !version.exact).any(valid)
        })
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
    current: &Current,
    proof: &Proof,
) -> Vec<String> {
    let kept: BTreeSet<&str> = cx
        .roster
        .iter()
        .filter_map(|unit| view.units.get(unit))
        .flatten()
        .filter(|version| version_reasons(cx, view, current, version).0.is_empty())
        .flat_map(|version| version.inputs.iter())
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
    let fresh = Current::of(cx.root, &inputs);
    let mut paths: Vec<String> = inputs
        .iter()
        .filter(|&&input| !fresh.holds(input) && !fresh.absent(input))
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
    let fresh = Current::of(cx.root, &inputs);
    let mut paths: Vec<String> = inputs
        .iter()
        .filter(|input| !fresh.holds(input) && !fresh.absent(input))
        .map(|input| input.path.clone())
        .collect();
    paths.sort();
    paths.into_iter().next()
}

/// The first changed whole-proof input that is absent now, and that a stored version of any unit reads, live or departed (PR 86
/// review round 3). A launch does not vouch for an absence unless it reads the path by content, and a failed open is no
/// content read. A unit that still lists the path may also stop listing it in this step. The full command decides it.
fn absent_reader_change(cx: &Judged<'_>, view: &View, proof: &Proof) -> Option<String> {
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
    let fresh = Current::of(cx.root, &inputs);
    let mut paths: Vec<String> = inputs
        .iter()
        .filter(|input| !fresh.holds(input) && fresh.absent(input))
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
    current: &Current,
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
    // A run usually finds every listing as it was, and then no excuse is read.
    let same = par_map(&entries, |input| listing_matches(cx.root, input));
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
    let valid = covered_reads(cx, view, current, &recorded);
    let rerun = rerun_reads(view, affected, &recorded);
    let mut covered = valid.clone();
    covered.extend(rerun.keys().cloned());
    let moved = par_map(&entries, |input| {
        !listing_holds(cx.root, view, cx.roster, input, proof, &covered)
    });
    if let Some(reason) = entries
        .iter()
        .zip(moved)
        .find_map(|(input, moved)| moved.then(|| format!("{} changed", safe(&input.path))))
    {
        return Err(reason);
    }
    // A name is excused here only in a listed directory whose listing changed, when no valid proof reads it, the whole
    // proof did not hold it, and it is a regular file now. Where a listing holds, none of its names appeared (rv43).
    let changed: BTreeSet<&str> = entries
        .iter()
        .zip(&same)
        .filter(|(input, held)| !**held && !matches!(input.path.as_str(), "" | "."))
        .map(|(input, _)| input.path.as_str())
        .collect();
    Ok(rerun
        .into_iter()
        .filter(|(path, _)| {
            !valid.contains(path)
                && !recorded.contains(path.as_str())
                && Path::new(path)
                    .parent()
                    .and_then(Path::to_str)
                    .is_some_and(|dir| changed.contains(dir))
                && is_regular(cx.root, path)
        })
        .map(|(path, units)| Excused { path, units })
        .collect())
}

/// Whether the names that a listing holds now give the digest that the whole proof records for it (spec 3.10, E16).
fn listing_matches(root: &Path, recorded: &Input) -> bool {
    match (
        recorded.id.strip_prefix("dl:"),
        listed(&from_key(root, &recorded.path)),
    ) {
        (Some(digest), Some(mut names)) => list_hash_of_names(&mut names) == digest,
        _ => false,
    }
}

/// The paths that a valid version of a roster unit reads by content, and that the whole proof did not hold as present
/// (spec 3.10, E16). A file such as a unit's flag can appear after the whole proof. The unit's version verified its
/// identity, so the unit's own proof covers the file. A version that does not hold covers nothing, and neither does a
/// unit that has left the roster.
fn covered_reads(
    cx: &Judged<'_>,
    view: &View,
    current: &Current,
    recorded: &BTreeSet<&str>,
) -> BTreeSet<String> {
    let mut reads = BTreeSet::new();
    for unit in cx.roster {
        for version in view.units.get(unit).into_iter().flatten() {
            if !version_reasons(cx, view, current, version).0.is_empty() {
                continue;
            }
            for &index in &version.inputs {
                let input = &view.table[index as usize];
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

/// Whether a root-relative key is a regular file now. A link is judged as a link, not by its target (spec 3.10, rv32).
fn is_regular(root: &Path, key: &str) -> bool {
    fs::symlink_metadata(from_key(root, key)).is_ok_and(|meta| meta.is_file())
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
/// - Added files: regular files under this directory that a valid unit proof reads, or that an affected unit's stored proof
///   names, and that the whole proof does not hold (`covered_reads` and `rerun_reads`). A directory or a link is never
///   excused (rv32). A name that only a stored proof names is checked after the launches (`unread_excuses`, rv34).
///
/// The root never excuses an added name. The candidate is the current names without the added names, plus the lost
/// names. It must give the recorded digest exactly, so any other added or removed name is a change.
fn listing_holds(
    root: &Path,
    view: &View,
    roster: &[String],
    recorded: &Input,
    proof: &Proof,
    covered: &BTreeSet<String>,
) -> bool {
    let (Some(digest), Some(mut names)) = (
        recorded.id.strip_prefix("dl:"),
        listed(&from_key(root, &recorded.path)),
    ) else {
        return false;
    };
    if list_hash_of_names(&mut names) == digest {
        return true;
    }
    let dir = Path::new(&recorded.path);
    let under = |key: &str| Path::new(key).parent() == Some(dir);
    // Every entry that the whole proof read by content or by stat. A unit that existed when the proof was recorded read
    // its own file, so its path is among these.
    let read_entries: BTreeSet<&str> = proof
        .inputs
        .iter()
        .filter(|read| read.id.starts_with("f:") || read.id.starts_with("x:"))
        .map(|read| read.path.as_str())
        .collect();
    // The root never excuses an added name. Elsewhere, a roster unit that the whole proof never read did not exist when
    // the proof was recorded. Each roster unit is either valid or affected, and an affected unit launches in this run, so
    // each such unit is excused here. `judge` runs this check before both the skip and the subset.
    let excused = !matches!(recorded.path.as_str(), "" | ".");
    let added: BTreeSet<Vec<u8>> = roster
        .iter()
        .filter(|unit| excused && under(unit.as_str()) && !read_entries.contains(unit.as_str()))
        .map(String::as_str)
        .chain(covered.iter().map(String::as_str))
        .filter(|path| excused && under(path))
        .filter_map(|path| {
            Path::new(path)
                .file_name()
                .map(|name| name.as_encoded_bytes().to_vec())
        })
        .collect();
    let lost: BTreeSet<Vec<u8>> = view
        .units
        .iter()
        .filter(|(unit, versions)| !versions.is_empty() && under(unit.as_str()))
        .map(|(unit, _)| unit.as_str())
        .chain(
            proof
                .inputs
                .iter()
                .filter(|read| read.id.starts_with("f:") || read.id.starts_with("x:"))
                .filter(|read| under(read.path.as_str()))
                .map(|read| read.path.as_str()),
        )
        .filter(|key| is_absent(&from_key(root, key)))
        .filter_map(|key| {
            Path::new(key)
                .file_name()
                .map(|name| name.as_encoded_bytes().to_vec())
        })
        .collect();
    // An added name is excused only while it is a regular file now (rv32): a directory, a link or another type is a change.
    let regular = regular_names(&from_key(root, &recorded.path));
    let mut candidate: Vec<Vec<u8>> = names
        .into_iter()
        .filter(|name| !(added.contains(name) && regular.contains(name)))
        .collect();
    candidate.extend(lost);
    list_hash_of_names(&mut candidate) == digest
}

/// The entry names of a listed directory as `identify` reads them. `None` when the path is absent, cannot be listed,
/// or is not a directory now.
fn listed(dir: &Path) -> Option<Vec<Vec<u8>>> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => fs::read_dir(dir)
            .ok()?
            .map(|entry| Some(entry.ok()?.file_name().as_encoded_bytes().to_vec()))
            .collect(),
        _ => None,
    }
}

/// The names of the regular files in a directory now, by each entry's own type, so a link is not one (spec 3.10, rv32).
fn regular_names(dir: &Path) -> BTreeSet<Vec<u8>> {
    let Ok(entries) = fs::read_dir(dir) else {
        return BTreeSet::new();
    };
    entries
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let regular = entry.file_type().ok()?.is_file();
            regular.then(|| entry.file_name().as_encoded_bytes().to_vec())
        })
        .collect()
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

/// The inputs and outputs that a decision checks: those of each roster unit's versions. The whole proof's entries are
/// not among them. E14 and E15 identify the whole proof's entries that they name, and only those.
fn checked<'a>(cx: &Judged<'_>, view: &'a View) -> Vec<&'a Input> {
    let mut entries = Vec::new();
    for unit in cx.roster {
        for version in view.units.get(unit).into_iter().flatten() {
            entries.extend(
                version
                    .inputs
                    .iter()
                    .map(|&index| &view.table[index as usize]),
            );
            entries.extend(
                version
                    .outputs
                    .iter()
                    .map(|&index| &view.table[index as usize]),
            );
        }
    }
    entries
}

/// The current identity of each checked entry, keyed by path and by whether its recorded identity lists a directory.
/// `input::verify` uses the same key and the same identity, so a check here agrees with a check there.
struct Current(HashMap<String, [Option<String>; 2]>);

impl Current {
    fn of(root: &Path, entries: &[&Input]) -> Current {
        let keys: Vec<(&str, bool)> = entries
            .iter()
            .filter(|input| {
                !matches!(
                    input.id.as_str(),
                    crate::input::SOCKET_ABSENT | crate::input::SOCKET_ROOT
                )
            })
            .map(|input| (input.path.as_str(), input.id.starts_with("dl:")))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let ids = par_map(&keys, |&(path, listed)| {
            identify(&from_key(root, path), !path.starts_with('/'), listed)
        });
        let mut map: HashMap<String, [Option<String>; 2]> = HashMap::new();
        for ((path, listed), id) in keys.into_iter().zip(ids) {
            map.entry(path.to_owned()).or_default()[usize::from(listed)] = id;
        }
        Current(map)
    }

    /// The current identity of `input`, or `None` when its path cannot be read.
    fn id(&self, input: &Input) -> Option<&str> {
        let listed = usize::from(input.id.starts_with("dl:"));
        self.0.get(input.path.as_str())?[listed].as_deref()
    }

    /// Whether `input` is as it was recorded.
    fn holds(&self, input: &Input) -> bool {
        if input.id == crate::input::SOCKET_ROOT {
            return true;
        }
        if input.id == crate::input::SOCKET_ABSENT {
            return crate::input::socket_mismatch(input).is_none();
        }
        self.id(input) == Some(input.id.as_str())
    }

    /// Whether `input` is absent now.
    fn absent(&self, input: &Input) -> bool {
        self.id(input) == Some("a")
    }
}

/// Step E13 (spec 3.9): the roster units whose proof no longer holds, each with its reason, in roster order. A unit
/// holds when one of its versions holds, and each version is judged against its own stamp, guard and entries.
fn analyse(cx: &Judged<'_>, view: &View, current: &Current) -> Vec<Affected> {
    let mut affected = Vec::new();
    for unit in cx.roster {
        let judged: Vec<(Vec<String>, Vec<String>)> = view
            .units
            .get(unit)
            .into_iter()
            .flatten()
            .map(|version| version_reasons(cx, view, current, version))
            .collect();
        if judged.is_empty() {
            affected.push(Affected {
                unit: unit.clone(),
                why: NEW.to_owned(),
                changed: Vec::new(),
            });
        } else if judged.iter().all(|(reasons, _)| !reasons.is_empty()) {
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
    }
    affected
}

/// Why one version no longer holds, in the order spec 3.9 gives: its age, its environment, its inputs and its outputs.
/// It also returns the inputs that changed, as root-relative keys (spec 3.11).
fn version_reasons(
    cx: &Judged<'_>,
    view: &View,
    current: &Current,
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
        if let Some(reason) = reference_miss_reason(cx.root, path) {
            reasons.push(reason);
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
fn global_change(cx: &Judged<'_>, view: &View, proof: &Proof, current: &Current) -> Option<String> {
    let proven: Vec<&Vec<Version>> = cx
        .roster
        .iter()
        .filter_map(|unit| view.units.get(unit))
        .filter(|versions| !versions.is_empty())
        .collect();
    if proven.is_empty() {
        return None;
    }
    // One pass finds the paths that every proven unit reads, and the paths whose recorded identity no longer holds for
    // some proven unit. The first shared path that changed, in path order, is named if its whole-proof entry differs.
    let mut readers: HashMap<&str, usize> = HashMap::new();
    let mut changed: BTreeSet<&str> = BTreeSet::new();
    for versions in &proven {
        let mut reads: BTreeSet<&str> = BTreeSet::new();
        for input in versions
            .iter()
            .flat_map(|version| version.inputs.iter())
            .map(|&index| &view.table[index as usize])
        {
            reads.insert(input.path.as_str());
            if !current.holds(input) {
                changed.insert(input.path.as_str());
            }
        }
        for path in reads {
            *readers.entry(path).or_insert(0) += 1;
        }
    }
    let shared: BTreeSet<&str> = readers
        .into_iter()
        .filter(|&(path, count)| count == proven.len() && changed.contains(path))
        .map(|(path, _)| path)
        .collect();
    shared.into_iter().find_map(|path| {
        // The whole proof's entry is identified here, and only for a path that changed (spec 3.10, E14).
        let differs = match proof.inputs.iter().find(|input| input.path == path) {
            None => true,
            Some(input) => Current::of(cx.root, &[input]).id(input) != Some(input.id.as_str()),
        };
        differs.then(|| path.to_owned())
    })
}

/// Step E15 (spec 3.10): an output of the whole proof that no roster unit's version lists must still hold. Only such an
/// output is identified.
fn output_missing(cx: &Judged<'_>, view: &View, proof: &Proof) -> Option<String> {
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
        let current = Current::of(cx.root, &[output]);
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

// Entry points for the differential oracle. The implementation above is the baseline.
pub(super) fn judgment(cx: &Judged<'_>, view: &View) -> Verdict {
    judge(cx, view)
}
pub(super) fn learning(cx: &Judged<'_>, view: &View) -> Result<Vec<String>, &'static str> {
    learn(cx, view)
}
pub(super) fn holding(cx: &Judged<'_>, view: &View) -> bool {
    holds(cx, view)
}
pub(super) fn units(cx: &Judged<'_>, view: &View, current: bool) -> (Vec<String>, bool) {
    learning_units(cx, view, current)
}

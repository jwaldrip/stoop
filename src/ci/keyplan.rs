//! Plan from managed pass witnesses and signed passes, never from Actions run history.
use super::*;
use crate::ci::environment::{self, CommandEnvironment, PlanArgs, TreeEntry};
use crate::ci::signed::{self, declared_values_match};
use crate::pass::{Candidate, CandidateQuery, Client as PassClient};
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Blob reads in flight at once. The pass service allows 10 requests per caller.
const PREFETCH_WIDTH: usize = 8;

struct KeySource {
    client: PassClient,
    // The inventory refuses a command key two legs share, so one environment
    // per key is enough.
    environment: BTreeMap<String, CommandEnvironment>,
    candidates: BTreeMap<String, Result<Vec<Candidate>, String>>,
    blobs: BTreeMap<String, Vec<u8>>,
    /// The proof deadline cut the current leg's search short.
    cut_short: Cell<bool>,
    deadline: Instant,
    proof_deadline: Instant,
    discovery_deadline: Instant,
    order: Vec<String>,
    current: String,
    scope: String,
    root: PathBuf,
    /// Shared by every leg: planning changes nothing on disk, and reading the index
    /// and each file once per leg spent most of the budget.
    observations: RefCell<crate::input::Observations>,
    /// Listings of a sparse checkout, by checkout, ignore rules and directory.
    listings: RefCell<HashMap<(usize, String, String), Option<String>>>,
    index_requests: Cell<u64>,
    index_pages: Cell<u64>,
    rechecks: Cell<u64>,
    blob_gets: Cell<u64>,
}

impl KeySource {
    fn collect(&mut self) {
        let mut cursors: BTreeMap<String, Option<String>> =
            self.order.iter().map(|key| (key.clone(), None)).collect();
        let mut queue: std::collections::VecDeque<String> = self.order.iter().cloned().collect();
        let mut pages: BTreeMap<String, usize> = BTreeMap::new();
        let mut retries: BTreeMap<String, u8> = BTreeMap::new();
        while !queue.is_empty() && Instant::now() < self.discovery_deadline {
            let mut queries = Vec::new();
            while queries.len() < crate::pass::MAX_BATCH_KEYS {
                let Some(key) = queue.pop_front() else { break };
                queries.push(CandidateQuery {
                    cursor: cursors.get(&key).cloned().flatten(),
                    environment: self.digest(&key),
                    key,
                });
            }
            let started = Instant::now();
            self.index_requests.set(self.index_requests.get() + 1);
            let results = match self
                .client
                .batch_candidates(&queries, Some(self.discovery_deadline))
            {
                Ok(results) => results,
                Err(error) => {
                    let throttled = matches!(&error, crate::pass::BatchError::Call(e)
                        if matches!(e.code.as_str(), "rate_limited" | "admission_limited"));
                    let retry = throttled
                        && queries
                            .iter()
                            .all(|q| retries.get(&q.key).copied().unwrap_or(0) < 3)
                        && crate::pass::pause_for_batch_retry(started, self.discovery_deadline);
                    if retry {
                        for query in queries {
                            *retries.entry(query.key.clone()).or_default() += 1;
                            queue.push_back(query.key);
                        }
                        continue;
                    }
                    let reason = match error {
                        crate::pass::BatchError::Unsupported(reason) => match reason {
                            crate::pass::Unsupported::LegacyEof
                            | crate::pass::Unsupported::Relay
                            | crate::pass::Unsupported::Service => {
                                "stored pass service does not support environment lookup"
                            }
                        },
                        crate::pass::BatchError::Call(error)
                            if matches!(
                                error.code.as_str(),
                                "rate_limited" | "admission_limited"
                            ) =>
                        {
                            "stored pass service rate limited"
                        }
                        crate::pass::BatchError::Call(_) => "stored pass service unavailable",
                    };
                    for query in queries {
                        self.candidates
                            .entry(query.key.clone())
                            .or_insert_with(|| Err(reason.into()));
                        cursors.remove(&query.key);
                    }
                    continue;
                }
            };
            for result in results {
                let key = result.key;
                let Some(page) = result.page else {
                    self.candidates
                        .entry(key.clone())
                        .or_insert_with(|| Err("hosted pass service refused lookup".into()));
                    cursors.remove(&key);
                    continue;
                };
                self.index_pages.set(self.index_pages.get() + 1);
                let rows = self
                    .candidates
                    .entry(key.clone())
                    .or_insert_with(|| Ok(Vec::new()));
                if let Ok(rows) = rows {
                    rows.extend(page.candidates);
                }
                let count = pages.entry(key.clone()).or_default();
                *count += 1;
                if let Some(cursor) = page.next_cursor {
                    if *count >= crate::pass::MAX_CANDIDATE_PAGES {
                        cursors.remove(&key);
                    } else {
                        cursors.insert(key.clone(), Some(cursor));
                        queue.push_back(key);
                    }
                } else {
                    cursors.remove(&key);
                }
            }
        }
        for key in cursors.keys() {
            self.candidates
                .entry(key.clone())
                .or_insert_with(|| Err("budget exhausted".into()));
        }
    }

    fn digest(&self, key: &str) -> Option<String> {
        self.environment
            .get(key)
            .map(|command| command.digest.clone())
    }

    /// The rows `walk` may use, newest first.
    fn usable<'a>(&self, rows: &'a [Candidate]) -> Vec<&'a Candidate> {
        let mut rows: Vec<_> = rows
            .iter()
            .filter(|row| {
                row.pass.contested_by.is_none()
                    && row
                        .witness
                        .as_ref()
                        .is_some_and(|w| w.valid() && w.run_id != self.current)
            })
            .collect();
        rows.sort_by_key(|row| {
            std::cmp::Reverse(
                row.witness
                    .as_ref()
                    .and_then(|w| w.run_id.parse::<u64>().ok())
                    .unwrap_or(0),
            )
        });
        rows
    }

    /// Reads what `walk` will ask for, several at a time: each usable row's
    /// path list and the newest row's proof. Newer rows go first, so the
    /// deadline drops the least likely matches, and half of the proof window
    /// stays for the walk.
    fn prefetch(&mut self) {
        let commands: Vec<_> = self
            .order
            .iter()
            .filter_map(|key| self.candidates.get(key)?.as_ref().ok())
            .map(|rows| self.usable(rows))
            .collect();
        let mut seen = BTreeSet::new();
        let mut wanted = Vec::new();
        for rank in 0..commands.iter().map(Vec::len).max().unwrap_or(0) {
            for row in commands.iter().filter_map(|rows| rows.get(rank)) {
                let proof = (rank == 0).then_some(&row.pass.proof_hash);
                for hash in std::iter::once(&row.pathset.blob_hash).chain(proof) {
                    if seen.insert(hash) {
                        wanted.push(hash);
                    }
                }
            }
        }
        let now = Instant::now();
        let until = now + self.proof_deadline.saturating_duration_since(now) / 2;
        let next = AtomicUsize::new(0);
        let client = &self.client;
        let read = || {
            let mut got = Vec::new();
            while Instant::now() < until {
                let Some(&hash) = wanted.get(next.fetch_add(1, Ordering::Relaxed)) else {
                    break;
                };
                let mut bytes = Vec::new();
                if client.get_blob(hash, &mut bytes, Some(until)).is_ok() {
                    got.push((hash.clone(), bytes));
                }
            }
            got
        };
        self.blobs = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..PREFETCH_WIDTH.min(wanted.len()))
                .map(|_| scope.spawn(read))
                .collect();
            workers
                .into_iter()
                .flat_map(|worker| worker.join().unwrap_or_default())
                .collect()
        });
        let read_count = next.load(Ordering::Relaxed).min(wanted.len()) as u64;
        self.blob_gets.set(self.blob_gets.get() + read_count);
    }

    fn blob(&self, hash: &str) -> Option<Cow<'_, [u8]>> {
        if let Some(bytes) = self.blobs.get(hash) {
            return Some(Cow::Borrowed(bytes));
        }
        self.blob_gets.set(self.blob_gets.get() + 1);
        let mut bytes = Vec::new();
        self.client
            .get_blob(hash, &mut bytes, Some(self.proof_deadline))
            .ok()?;
        Some(Cow::Owned(bytes))
    }

    fn check_row(
        &self,
        ctx: &mut PlanCtx<'_>,
        leg: &Leg,
        i: usize,
        row: &Candidate,
    ) -> Option<proof::Proof> {
        let witness = row.witness.as_ref()?;
        if !witness.valid() || witness.run_id == self.current || row.pass.contested_by.is_some() {
            return None;
        }
        let bytes = self.blob(&row.pass.proof_hash)?;
        let shared = proof::Proof::from_shared(&bytes)?;
        if shared.encoded_argv.is_some() {
            return None;
        }
        let proof = shared.proof;
        let identity = proof.shell_identity.as_ref()?;
        if proof.signature(&leg.commands[i]) != row.pass.signature
            || proof.actions_source.is_none()
            || proof.scope.as_deref() != Some(self.scope.as_str())
            || proof.cwd.as_ref() != Some(&leg.directories[i])
            || identity.matrix != leg.identities[i]
            || !identity.matches(
                &leg.commands[i],
                &leg.directories[i],
                Some(&self.scope),
                &proof.argv,
            )
            || proof.command_identity.is_some()
            || proof.view.is_none()
            || proof
                .shared_index()
                .is_none_or(|(paths, content)| paths.id != row.pathset.id || content != row.content)
            || ctx.proofs.is_refused(&leg.commands[i]).unwrap_or(true)
            || !declared_values_match(
                ctx.salt.as_deref(),
                leg,
                &self.environment.get(&leg.commands[i])?.declared,
                &proof,
            )
        {
            return None;
        }
        Some(proof)
    }

    fn evaluate_prefix(
        &self,
        ctx: &mut PlanCtx<'_>,
        w: &Workflow,
        id: &str,
        leg: &Leg,
        selected: &[(Candidate, proof::Proof)],
    ) -> bool {
        let Some(witness) = selected.first().and_then(|(row, _)| row.witness.as_ref()) else {
            return false;
        };
        let proofs: Vec<_> = selected.iter().map(|(_, proof)| proof.clone()).collect();
        signed::evaluate(
            ctx,
            w,
            id,
            leg,
            &proofs,
            &witness.sha,
            Some(format!("{}/{}", witness.run_id, witness.run_attempt)),
            None,
        )
        .is_ok()
    }

    fn walk(
        &self,
        ctx: &mut PlanCtx<'_>,
        w: &Workflow,
        id: &str,
        leg: &Leg,
        i: usize,
        selected: &mut Vec<(Candidate, proof::Proof)>,
    ) -> bool {
        if i == leg.commands.len() {
            return true;
        }
        let Some(Ok(rows)) = self.candidates.get(&leg.commands[i]) else {
            return false;
        };
        let rows = self.usable(rows);
        if rows.is_empty() {
            return false;
        }
        if Instant::now() >= self.proof_deadline {
            self.cut_short.set(true);
            return false;
        }
        // Passes that share a path list can still differ in proof, so a failed
        // one does not rule out the next.
        let mut tried: BTreeMap<&str, usize> = BTreeMap::new();
        let mut downloads = 0;
        let mut views: BTreeMap<String, Option<proof::PathsetView>> = BTreeMap::new();
        let ignore = crate::ignore::catalog_ignore(&self.root, &leg.ignores[i], &[]).ok();
        let rules = ignore.as_ref().map(|ignore| ignore.patterns().join("\n"));
        let rounds = if i == 0 { 1 } else { 2 };
        'choices: for round in 0..rounds {
            for row in rows.iter().copied() {
                let view = views.entry(row.pathset.id.clone()).or_insert_with(|| {
                    let bytes = self.blob(&row.pathset.blob_hash)?;
                    let paths =
                        serde_json::from_slice::<Vec<crate::pass::PathEntry>>(&bytes).ok()?;
                    if proof::pathset_id(&paths) != row.pathset.id {
                        return None;
                    }
                    let checkout = ctx
                        .tree
                        .checkout()
                        .map(|c| std::sync::Arc::as_ptr(c) as usize);
                    Some(
                        ignore
                            .as_ref()
                            .zip(rules.as_ref())
                            .and_then(|(ignore, rules)| {
                                proof::pathset_view_with(
                                    &self.root,
                                    &paths,
                                    ignore,
                                    &mut self.observations.borrow_mut(),
                                    &|| Instant::now() >= self.proof_deadline,
                                    &mut |entry| {
                                        let checkout = checkout?;
                                        let mut observe = || {
                                            crate::plan::eval::sparse_entry_id(
                                                ctx.tree, ignore, entry,
                                            )
                                        };
                                        // A file is one lookup; a listing walks the tree.
                                        if !entry.listed {
                                            return observe();
                                        }
                                        let key = (checkout, rules.clone(), entry.path.clone());
                                        self.listings
                                            .borrow_mut()
                                            .entry(key)
                                            .or_insert_with(observe)
                                            .clone()
                                    },
                                )
                            })
                            .unwrap_or(proof::PathsetView::Unknown),
                    )
                });
                let Some(view) = view else { continue };
                let admission = view.admit(&row.content);
                if i == 0 && admission == proof::Admit::Never {
                    continue;
                }
                if i > 0 && (admission == proof::Admit::Now) != (round == 0) {
                    continue;
                }
                let attempts = tried.entry(row.pathset.id.as_str()).or_default();
                if *attempts >= MAX_PASSES_PER_PATHSET {
                    continue;
                }
                if downloads >= MAX_PROOFS_PER_COMMAND {
                    break 'choices;
                }
                *attempts += 1;
                downloads += 1;
                let Some(proof) = self.check_row(ctx, leg, i, row) else {
                    continue;
                };
                selected.push((row.clone(), proof));
                if self.evaluate_prefix(ctx, w, id, leg, selected)
                    && self.walk(ctx, w, id, leg, i + 1, selected)
                {
                    return true;
                }
                selected.pop();
            }
        }
        if Instant::now() >= self.proof_deadline {
            self.cut_short.set(true);
        }
        false
    }

    fn recheck(&self, key: &str, row: &Candidate) -> bool {
        let Some(cursor) = before_signature(&row.pass.signature) else {
            return false;
        };
        let query = CandidateQuery {
            key: key.to_owned(),
            cursor: Some(cursor),
            environment: self.digest(key),
        };
        self.rechecks.set(self.rechecks.get() + 1);
        let result = self.client.batch_candidates(&[query], Some(self.deadline));
        let Ok(mut result) = result else {
            if std::env::var("STOOP_CI_DEBUG_INPUTS").as_deref() == Ok("1") {
                eprintln!("stoop: pass recheck request failed");
            }
            return false;
        };
        result.pop().and_then(|r| r.page).is_some_and(|page| {
            page.candidates.iter().any(|candidate| {
                candidate.pass.signature == row.pass.signature
                    && candidate.pass.proof_hash == row.pass.proof_hash
                    && candidate.pass.contested_by.is_none()
                    && candidate.witness == row.witness
            })
        })
    }
}

const MAX_PROOFS_PER_COMMAND: usize = 8;
const MAX_PASSES_PER_PATHSET: usize = 3;

fn before_signature(signature: &str) -> Option<String> {
    let mut bytes = signature.strip_prefix("s-")?.as_bytes().to_vec();
    if bytes.len() != 64 {
        return None;
    }
    for b in bytes.iter_mut().rev() {
        match *b {
            b'1'..=b'9' | b'b'..=b'f' => {
                *b -= 1;
                return Some(format!("s-{}", String::from_utf8(bytes).ok()?));
            }
            b'a' => {
                *b = b'9';
                return Some(format!("s-{}", String::from_utf8(bytes).ok()?));
            }
            b'0' => *b = b'f',
            _ => return None,
        }
    }
    None
}

pub(super) struct Inputs<'a> {
    pub o: &'a Options,
    pub workflow: &'a Workflow,
    pub entries: &'a [Entry],
    pub root: &'a std::path::Path,
    pub scope: &'a str,
    pub current: &'a str,
    pub setup: &'a [TreeEntry],
}

/// How long reading signed passes may take: 20 seconds, and no more than half of
/// what is left, so checking them keeps the rest.
fn signed_fetch_deadline(now: Instant, signed_deadline: Instant) -> Instant {
    (now + signed_deadline.saturating_duration_since(now) / 2).min(now + Duration::from_secs(20))
}

pub(super) fn decide(
    input: Inputs<'_>,
    ctx: &mut PlanCtx<'_>,
    client: PassClient,
    deadline: Instant,
) -> Plan {
    let Inputs {
        o,
        workflow,
        entries,
        root,
        scope,
        current,
        setup,
    } = input;
    let started = Instant::now();
    let eligible_legs_count = eligible_legs(entries).count();
    let eligible_commands_count: usize = eligible_legs(entries)
        .map(|(_, leg)| leg.commands.len())
        .sum();
    let args = PlanArgs {
        plan: o.plan.clone(),
        runners: o.runners.clone(),
        neutral: o.neutral.clone(),
        setup_inputs: o.setup_inputs.clone(),
        sparse_env: o.sparse_env.clone(),
        matrices: Vec::new(),
        root: root.to_path_buf(),
    };
    let mut environments = BTreeMap::new();
    let mut order = Vec::new();
    let mut errors = BTreeMap::new();
    for (id, leg) in eligible_legs(entries) {
        match environment::for_leg(workflow, &args, id, &leg.value, Some(scope), setup) {
            Ok(map) => {
                for key in &leg.commands {
                    if map.contains_key(key) && !environments.contains_key(key) {
                        order.push(key.clone());
                    }
                }
                environments.extend(map);
            }
            Err(reason) => {
                errors.insert(leg.key.clone(), reason);
            }
        }
    }
    let mut source = KeySource {
        client,
        environment: environments,
        candidates: BTreeMap::new(),
        blobs: BTreeMap::new(),
        cut_short: Cell::new(false),
        deadline,
        proof_deadline: Instant::now() + deadline.saturating_duration_since(Instant::now()) * 3 / 4,
        discovery_deadline: Instant::now() + deadline.saturating_duration_since(Instant::now()) / 2,
        order,
        current: current.to_owned(),
        scope: scope.to_owned(),
        root: root.to_path_buf(),
        observations: RefCell::new(crate::input::Observations::planning()),
        listings: RefCell::default(),
        index_requests: Cell::new(0),
        index_pages: Cell::new(0),
        rechecks: Cell::new(0),
        blob_gets: Cell::new(0),
    };
    source.collect();
    source.prefetch();
    let signed_deadline = started + deadline.saturating_duration_since(started) * 7 / 8;
    // Signed passes come from developers' machines: whoever can push the ref,
    // narrowed by the default branch's policy if it has one. Managed passes are
    // collected first, so signed ones never spend their budget.
    let fetch_deadline = signed_fetch_deadline(Instant::now(), signed_deadline);
    let set_in_ci = signed::set_in_ci(workflow, &o.plan);
    let signed = source
        .client
        .signed_recipient(fetch_deadline)
        .and_then(|recipient| {
            eprintln!("stoop: signed pass recipient {recipient}");
            signed::publish_for_recorders(&recipient, &set_in_ci);
            signed::Planner::open(
                &source.client,
                &recipient,
                &source.order.iter().cloned().collect(),
                fetch_deadline,
            )
        });
    let set_in_ci = match &signed {
        Some(planner) => planner.set_in_ci(set_in_ci),
        None => set_in_ci,
    };
    let mut signed_offered = 0usize;
    let mut checkouts = BTreeMap::new();
    let mut plan = select(entries, |id, leg| {
        if let Some(reason) = errors.get(&leg.key) {
            return Err(reason.clone());
        }
        let mut views = leg.commands.iter().map(|key| {
            let command = source.environment.get(key);
            command.map_or((None, false), |c| (c.sparse.as_ref(), c.installs_bound))
        });
        let (patterns, installs_bound) = views.next().unwrap_or((None, false));
        if views.any(|other| other != (patterns, installs_bound)) {
            return Err("commands of the leg see different checkouts".into());
        }
        let checkout = match patterns {
            None => None,
            Some(patterns) => Some(
                checkouts
                    .entry(patterns.clone())
                    .or_insert_with(|| {
                        ctx.tree
                            .sparse_checkout(patterns)
                            .map_err(|e| format!("sparse checkout: {}", run::safe(&e.0)))
                    })
                    .clone()?,
            ),
        };
        ctx.tree.set_checkout(checkout);
        ctx.tree.set_installs_bound(installs_bound);
        let managed = (|| -> Result<Proven, String> {
            for key in &leg.commands {
                match source.candidates.get(key) {
                    Some(Err(reason)) => return Err(reason.clone()),
                    None => return Err("budget exhausted".into()),
                    Some(Ok(_)) => {}
                }
            }
            let mut chosen = Vec::new();
            source.cut_short.set(false);
            if !source.walk(ctx, workflow, id, leg, 0, &mut chosen) {
                return Err(if source.cut_short.get() {
                    "budget exhausted"
                } else {
                    "no matching pass"
                }
                .into());
            }
            if chosen
                .iter()
                .zip(&leg.commands)
                .any(|((row, _), key)| !source.recheck(key, row))
            {
                return Err("pass changed during planning".into());
            }
            let witness = chosen[0].0.witness.as_ref().ok_or("missing witness")?;
            let url = format!(
                "https://github.com/{}/actions/runs/{}/job/{}",
                run::env_str("GITHUB_REPOSITORY").unwrap_or_default(),
                witness.run_id,
                witness.job_id
            );
            let reused = chosen
                .iter()
                .filter_map(|(row, _)| {
                    let w = row.witness.as_ref()?;
                    (row.pass.origin.run_id != w.run_id
                        || row.pass.origin.run_attempt != w.run_attempt)
                        .then(|| {
                            format!("{}/{}", row.pass.origin.run_id, row.pass.origin.run_attempt)
                        })
                })
                .collect();
            Ok(Proven {
                url: Some(url),
                signed: None,
                managed_source: true,
                reused,
                durations: chosen.iter().map(|(_, p)| p.duration_ms).collect(),
                managed: chosen
                    .iter()
                    .zip(&leg.commands)
                    .map(|((row, _), key)| {
                        let reused = row.witness.as_ref().is_some_and(|w| {
                            row.pass.origin.run_id != w.run_id
                                || row.pass.origin.run_attempt != w.run_attempt
                        });
                        ManagedSelection {
                            key: key.clone(),
                            signature: row.pass.signature.clone(),
                            hash: row.pass.proof_hash.clone(),
                            reuse: reused.then_some(()),
                        }
                    })
                    .collect(),
            })
        })();
        let Err(reason) = managed else {
            return managed;
        };
        match signed.as_ref().and_then(|signed| {
            signed.prove(
                workflow,
                scope,
                &set_in_ci,
                ctx,
                id,
                leg,
                &source.environment,
                signed_deadline,
            )
        }) {
            None => Err(reason),
            Some(Err(refusal)) => {
                signed_offered += 1;
                Err(format!("{reason}; signed pass refused: {refusal}"))
            }
            Some(Ok(proven)) => {
                signed_offered += 1;
                Ok(Proven {
                    url: None,
                    durations: proven.durations.clone(),
                    signed: Some(proven),
                    managed_source: false,
                    reused: Vec::new(),
                    managed: Vec::new(),
                })
            }
        }
    });
    let mut omitted_legs = 0usize;
    let mut omitted_commands = 0usize;
    if let Some(jobs) = plan.report["jobs"].as_array() {
        for job in jobs {
            if let Some(legs) = job["legs"].as_array() {
                for leg in legs {
                    if leg["decision"] == "skip" {
                        omitted_legs += 1;
                        omitted_commands += leg["commands"].as_array().map_or(0, Vec::len);
                    }
                }
            }
        }
    }
    plan.reach = Some(json!({
        "signed": {"offered": signed_offered},
        "legs": {"eligible": eligible_legs_count, "omitted": omitted_legs},
        "commands": {"eligible": eligible_commands_count, "omitted": omitted_commands},
        "ms": {"total": started.elapsed().as_millis().min(u64::MAX as u128) as u64},
        "service": {
            "index_requests": source.index_requests.get(),
            "index_pages": source.index_pages.get(),
            "rechecks": source.rechecks.get(),
            "blobs": source.blob_gets.get()
        }
    }));
    plan
}

#[cfg(test)]
mod tests {
    use super::{before_signature, signed_fetch_deadline};
    use std::time::{Duration, Instant};

    #[test]
    fn reading_signed_passes_keeps_half_of_the_remaining_budget() {
        let now = Instant::now();
        let at = |seconds| now + Duration::from_secs(seconds);
        assert_eq!(signed_fetch_deadline(now, at(8)), at(4));
        assert_eq!(signed_fetch_deadline(now, at(600)), at(20));
        // Collection that used the whole budget leaves none to read with.
        assert_eq!(signed_fetch_deadline(at(9), at(8)), at(9));
    }

    #[test]
    fn preceding_cursor_handles_hex_borrow_and_rejects_invalid_signatures() {
        assert_eq!(
            before_signature(&format!("s-{}10", "0".repeat(62))),
            Some(format!("s-{}0f", "0".repeat(62)))
        );
        assert_eq!(
            before_signature(&format!("s-{}a0", "0".repeat(62))),
            Some(format!("s-{}9f", "0".repeat(62)))
        );
        assert_eq!(before_signature(&format!("s-{}", "0".repeat(64))), None);
        assert_eq!(before_signature("s-bad"), None);
    }
}

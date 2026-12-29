//! Plan from managed pass witnesses, never from Actions run history.
use super::*;
use crate::ci::environment::{self, PlanArgs, TreeEntry};
use crate::pass::{Candidate, CandidateQuery, Client as PassClient};

struct KeySource {
    client: PassClient,
    environment: BTreeMap<String, String>,
    candidates: BTreeMap<String, Result<Vec<Candidate>, String>>,
    deadline: Instant,
    current: String,
    scope: String,
    root: PathBuf,
}

impl KeySource {
    fn collect(&mut self) {
        let mut cursors: BTreeMap<String, Option<String>> = self
            .environment
            .keys()
            .map(|key| (key.clone(), None))
            .collect();
        let mut pages: BTreeMap<String, usize> = BTreeMap::new();
        while !cursors.is_empty() && Instant::now() < self.deadline {
            let queries: Vec<_> = cursors
                .iter()
                .take(crate::pass::MAX_BATCH_KEYS)
                .map(|(key, cursor)| CandidateQuery {
                    key: key.clone(),
                    cursor: cursor.clone(),
                    environment: self.environment.get(key).cloned(),
                })
                .collect();
            let result = self.client.batch_candidates(&queries, Some(self.deadline));
            let Ok(results) = result else {
                for query in queries {
                    self.candidates.insert(
                        query.key.clone(),
                        Err("hosted pass service unavailable".into()),
                    );
                    cursors.remove(&query.key);
                }
                continue;
            };
            for result in results {
                let key = result.key;
                let Some(page) = result.page else {
                    self.candidates.insert(
                        key.clone(),
                        Err("hosted pass service refused lookup".into()),
                    );
                    cursors.remove(&key);
                    continue;
                };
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
                        self.candidates
                            .insert(key.clone(), Err("candidate limit exceeded".into()));
                        cursors.remove(&key);
                    } else {
                        cursors.insert(key, Some(cursor));
                    }
                } else {
                    cursors.remove(&key);
                }
            }
        }
        for key in cursors.keys() {
            self.candidates
                .insert(key.clone(), Err("budget exhausted".into()));
        }
    }

    fn blob(&self, hash: &str) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        self.client
            .get_blob(hash, &mut bytes, Some(self.deadline))
            .ok()?;
        Some(bytes)
    }

    fn check_row(
        &self,
        ctx: &mut PlanCtx<'_>,
        id: &str,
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
        {
            return None;
        }
        let _ = id;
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
        let mut steps = Vec::new();
        for (i, (_, proof)) in selected.iter().enumerate() {
            if ctx
                .proofs
                .import_verified(&leg.commands[i], proof.clone())
                .is_err()
            {
                return false;
            }
            steps.push(StepRecord {
                key: leg.commands[i].clone(),
                proof: proof.digest(),
                how: StepHow::Ran,
            });
        }
        let Some((first, _)) = selected.first() else {
            return false;
        };
        let Some(witness) = first.witness.as_ref() else {
            return false;
        };
        let spec = JobSpec {
            workflow: w.name.clone(),
            path: w.path.clone(),
            job: id.to_owned(),
            leg: leg.dimension.clone(),
            key: Some(leg.key.clone()),
            runs_on: json!(match leg.platform.as_deref() {
                Some("linux/aarch64") => "ubuntu-24.04-arm",
                Some("linux/x86_64") => "ubuntu-latest",
                _ => &leg.runner,
            }),
            needs: Vec::new(),
            if_text: None,
            steps: selected
                .iter()
                .enumerate()
                .map(|(i, _)| StepSpec::Traced {
                    index: i + 1,
                    key: leg.commands[i].clone(),
                    max_age: leg.max_ages[i],
                    ignore: leg.ignores[i].clone(),
                })
                .collect(),
            blocked: None,
            actions: Vec::new(),
            images: Vec::new(),
        };
        let source = VerifiedJob(
            JobRecord {
                created: selected.iter().map(|(_, p)| p.created).min().unwrap_or(0),
                started: 0,
                status: Some(RecordStatus::Passed),
                failed: None,
                actions: BTreeMap::new(),
                commit: Some(witness.sha.clone()),
                host: BTreeMap::new(),
                event_path: ctx.event_path.clone(),
                run: Some(format!("{}/{}", witness.run_id, witness.run_attempt)),
                steps,
                attest: None,
                workflow_ref: None,
                job_workflow_ref: None,
            },
            leg.restore_safe,
        );
        eval::with_verified_job(&spec, ctx, &source).skip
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
        if Instant::now() >= self.deadline {
            return false;
        }
        let Some(Ok(rows)) = self.candidates.get(&leg.commands[i]) else {
            return false;
        };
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
        let mut seen = BTreeSet::new();
        for row in rows {
            if !seen.insert(&row.pathset.id) {
                continue;
            }
            if seen.len() > 8 {
                break;
            }
            let Some(paths) = self.blob(&row.pathset.blob_hash).and_then(|bytes| {
                serde_json::from_slice::<Vec<crate::pass::PathEntry>>(&bytes).ok()
            }) else {
                continue;
            };
            if proof::pathset_id(&paths) != row.pathset.id {
                continue;
            }
            if i == 0 {
                if let Ok(ignore) = crate::ignore::catalog_ignore(&self.root, &leg.ignores[i], &[])
                {
                    let mut observations = crate::input::Observations::new();
                    if proof::pathset_view(&self.root, &paths, &ignore, &mut observations, &|| {
                        Instant::now() >= self.deadline
                    })
                    .is_some_and(|view| view.admit(&row.content) == proof::Admit::Never)
                    {
                        continue;
                    }
                }
            }
            let Some(proof) = self.check_row(ctx, id, leg, i, row) else {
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
        false
    }

    fn recheck(&self, key: &str, row: &Candidate) -> bool {
        let Some(cursor) = before_signature(&row.pass.signature) else {
            return false;
        };
        let query = CandidateQuery {
            key: key.to_owned(),
            cursor: Some(cursor),
            environment: self.environment.get(key).cloned(),
        };
        let Ok(mut result) = self.client.batch_candidates(&[query], Some(self.deadline)) else {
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

pub(super) fn decide(
    o: &Options,
    workflow: &Workflow,
    entries: &[Entry],
    root: &std::path::Path,
    scope: &str,
    ctx: &mut PlanCtx<'_>,
    client: PassClient,
    current: &str,
    setup: &[TreeEntry],
    deadline: Instant,
) -> Plan {
    let args = PlanArgs {
        plan: o.plan.clone(),
        runners: o.runners.clone(),
        neutral: o.neutral.clone(),
        setup_inputs: o.setup_inputs.clone(),
    };
    let mut environments = BTreeMap::new();
    let mut errors = BTreeMap::new();
    for (id, leg) in eligible_legs(entries) {
        match environment::for_leg(workflow, &args, id, &leg.value, Some(scope), setup) {
            Ok(map) => environments.extend(map),
            Err(reason) => {
                errors.insert(leg.key.clone(), reason);
            }
        }
    }
    let mut source = KeySource {
        client,
        environment: environments,
        candidates: BTreeMap::new(),
        deadline,
        current: current.to_owned(),
        scope: scope.to_owned(),
        root: root.to_path_buf(),
    };
    source.collect();
    select(entries, |id, leg| {
        if let Some(reason) = errors.get(&leg.key) {
            return Err(reason.clone());
        }
        let mut chosen = Vec::new();
        if !source.walk(ctx, workflow, id, leg, 0, &mut chosen) {
            return Err("no matching pass".into());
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
                (row.pass.origin.run_id != w.run_id || row.pass.origin.run_attempt != w.run_attempt)
                    .then(|| format!("{}/{}", row.pass.origin.run_id, row.pass.origin.run_attempt))
            })
            .collect();
        Ok(Proven {
            url,
            source: None,
            managed_source: true,
            reused,
            durations: chosen.iter().map(|(_, p)| p.duration_ms).collect(),
            managed: Vec::new(),
        })
    })
}

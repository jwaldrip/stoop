//! Signed passes in CI. The planner and `stoop pass record` share one admission,
//! so what the recorder says would skip is what the planner accepts.
use super::{environment::CommandEnvironment, model::Leg, plan::VerifiedJob, runner};
use crate::{
    gha::workflow::Workflow,
    gittree::GitTree,
    job::{JobRecord, RecordStatus, StepHow, StepRecord},
    pass::Client,
    plan::{
        eval::{self, PlanCtx},
        spec::{JobSpec, StepSpec},
    },
    proof::{Proof, Store},
    run,
    signed::{self, Policy, Statement},
    sync::PassRemote,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

const BILLION: u64 = 1_000_000_000;
/// Records fetched per signer and command. Other branches record the same command.
const PER_KEY: usize = 4;
/// Proof bytes one plan keeps once expanded. Records compress well, so the
/// transport's limit alone does not bound them.
const MAX_EXPANDED: u64 = 128 * 1024 * 1024;
/// Names whose value may differ on the recording machine: where things live, not what is run.
pub(super) const HOST_ENV: &[&str] = &["CI", "HOME", "LANG", "PATH", "RUNNER_TEMP", "TMPDIR"];

/// Whether the planned run gives every declared name the value the proof
/// recorded. A command's declared environment is literal or comes from its leg.
pub(super) fn declared_values_match(
    salt: Option<&[u8]>,
    leg: &Leg,
    declared: &BTreeMap<String, Value>,
    proof: &Proof,
) -> bool {
    declared.iter().all(|(name, raw)| {
        let Some(recorded) = proof.env.get(name) else {
            return true;
        };
        declared_value(leg, raw).is_some_and(|value| {
            recorded != run::ENV_UNSET && run::env_hash(name, &value, salt) == *recorded
        })
    })
}

pub(super) fn declared_value(leg: &Leg, raw: &Value) -> Option<String> {
    match raw {
        Value::String(text) => crate::gha::matrix::render(text, &leg.value).ok(),
        Value::Bool(_) | Value::Number(_) => Some(raw.to_string()),
        _ => None,
    }
}

/// `job/leg`, as a policy names it. A matrix that declares no leg id uses the job name.
pub(super) fn leg_ref(job: &str, leg: &Leg) -> String {
    let id = leg
        .value
        .pointer("/leg/id")
        .and_then(Value::as_str)
        .unwrap_or(&leg.name);
    format!("{job}/{id}")
}

pub(super) fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| time.as_nanos().min(u64::MAX as u128) as u64)
}

/// What a record must match besides its signature.
pub(super) struct Admission<'a> {
    pub policy: &'a Policy,
    pub workflow: &'a Workflow,
    pub scope: &'a str,
    pub salt: Option<&'a [u8]>,
    pub now_ns: u64,
    /// Names set where the leg will run. A record that saw one unset is refused.
    pub set_in_ci: &'a BTreeSet<String>,
}

impl Admission<'_> {
    /// `tree` holds the files the proof read, to search them for runner variables.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn admit(
        &self,
        tree: &mut GitTree,
        job: &str,
        leg: &Leg,
        i: usize,
        environment: &CommandEnvironment,
        statement: &Statement,
        bytes: &[u8],
    ) -> Result<Proof, String> {
        let policy = self.policy;
        if self.workflow.path != policy.workflow {
            return Err("the policy covers another workflow".into());
        }
        let name = leg_ref(job, leg);
        let key = &leg.commands[i];
        let recipient = signed::encode_key("x25519", &policy.recipient()?);
        if statement.repository != policy.repository || statement.recipient != recipient {
            return Err("made for another repository or recipient".into());
        }
        if !policy
            .trusted()
            .get(&statement.signer)
            .is_some_and(|(_, _, legs)| signed::leg_matches(legs, &name))
        {
            return Err("its signer is not trusted for this leg".into());
        }
        if statement.leg != name || statement.key != *key {
            return Err("made for another command".into());
        }
        let oldest = self
            .now_ns
            .saturating_sub(policy.max_age()?.saturating_mul(BILLION));
        if statement.finished_ns < oldest {
            return Err("expired".into());
        }
        if statement.finished_ns < statement.started_ns
            || statement.finished_ns > self.now_ns.saturating_add(300 * BILLION)
        {
            return Err("its times are not possible".into());
        }
        if !statement.passed {
            return Err("it records a failure".into());
        }
        if statement.environment != environment.digest {
            return Err("the job environment differs".into());
        }
        runner::within_limits(
            &self.workflow.root["jobs"][job],
            leg,
            i,
            statement.wall_ns(),
        )?;
        let shared = Proof::from_shared(bytes).ok_or("unreadable or outdated proof")?;
        let proof = shared.proof;
        let identity = proof.shell_identity.as_ref().ok_or("not a shell command")?;
        if shared.encoded_argv.is_some()
            || proof.command_identity.is_some()
            || proof.view.is_none()
            || proof.scope.as_deref() != Some(self.scope)
            || proof.cwd.as_ref() != Some(&leg.directories[i])
            || identity.matrix != leg.identities[i]
            || !identity.matches(key, &leg.directories[i], Some(self.scope), &proof.argv)
        {
            return Err("its proof is for another command".into());
        }
        let provenance = proof.provenance.as_ref().ok_or("proof lacks provenance")?;
        if provenance.os != statement.os || provenance.arch != statement.arch {
            return Err("its proof platform differs from its statement".into());
        }
        if !declared_values_match(self.salt, leg, &environment.declared, &proof) {
            return Err("a declared environment value differs".into());
        }
        for (variable, hash) in &proof.env {
            if !environment.declared.contains_key(variable)
                && !HOST_ENV.contains(&variable.as_str())
                && !variable.starts_with("GIT_CONFIG_")
            {
                return Err(format!(
                    "it read {variable}, which the job does not declare"
                ));
            }
            if hash == run::ENV_UNSET && self.set_in_ci.contains(variable) {
                return Err(format!("{variable} was unset there and is set here"));
            }
        }
        let script = leg
            .scripts
            .get(i)
            .and_then(Option::as_ref)
            .ok_or("not a shell command")?;
        runner::reads_runner_only(tree, leg, &script.body, environment, self.set_in_ci, &proof)?;
        if Some(format!("{}/{}", statement.os, statement.arch)) != leg.platform {
            self.portable(job, leg, i, statement, &proof)?;
        }
        Ok(proof)
    }

    /// Another platform's pass counts only for a leg the policy declares portable.
    fn portable(
        &self,
        job: &str,
        leg: &Leg,
        i: usize,
        statement: &Statement,
        proof: &Proof,
    ) -> Result<(), String> {
        let entry = self
            .policy
            .portable
            .get(&leg_ref(job, leg))
            .ok_or("the leg is not declared platform independent")?;
        let script = leg
            .scripts
            .get(i)
            .and_then(Option::as_ref)
            .ok_or("not a shell command")?;
        if entry.run != script.body {
            return Err("the command differs from the declared portable command".into());
        }
        if !statement.portable {
            return Err("it was recorded without the portable guards".into());
        }
        let allowed = self.policy.native_packages();
        if let Some(package) = statement.native.iter().find(|p| !allowed.contains(p)) {
            return Err(format!(
                "it was recorded allowing {package}, which the policy no longer allows"
            ));
        }
        // An overlay proof cannot say whether the network was used; the recording
        // sandbox is what keeps a portable run off it.
        if script.flags.iter().any(|flag| flag == "--allow-network") {
            return Err("a portable command cannot use the network".into());
        }
        if !proof.probes.is_empty() {
            return Err("a portable command cannot use probes".into());
        }
        if proof
            .restore
            .as_ref()
            .is_some_and(|restore| !restore.derived)
        {
            return Err("a portable command cannot declare outputs".into());
        }
        for name in &entry.tools {
            let tool = self.policy.tools.get(name).ok_or("unknown tool")?;
            if statement.tools.get(name) != Some(&tool.expect) {
                return Err(format!("it used another {name} version"));
            }
            // A pinned script's hash covers its job's defaults, not the workflow's.
            if tool.pin.starts_with("run:") && !self.workflow.root["defaults"]["run"].is_null() {
                return Err(format!(
                    "workflow run defaults decide where {name} is installed"
                ));
            }
            runner::installs(&self.workflow.root["jobs"][job], leg, i, name, tool)?;
        }
        Ok(())
    }
}

/// Load the proofs and compare their inputs with this checkout, as the planner
/// does for any verified job.
#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate(
    ctx: &mut PlanCtx<'_>,
    workflow: &Workflow,
    job: &str,
    leg: &Leg,
    proofs: &[Proof],
    commit: &str,
    run_id: Option<String>,
    recorded_on: Option<(String, String)>,
) -> Result<(), String> {
    let mut steps = Vec::new();
    for (i, proof) in proofs.iter().enumerate() {
        ctx.proofs
            .import_verified(&leg.commands[i], proof.clone())
            .map_err(|_| "cannot load the proof")?;
        steps.push(StepRecord {
            key: leg.commands[i].clone(),
            proof: proof.digest(),
            how: StepHow::Ran,
        });
    }
    let spec = JobSpec {
        workflow: workflow.name.clone(),
        path: workflow.path.clone(),
        job: job.to_owned(),
        leg: leg.dimension.clone(),
        key: Some(leg.key.clone()),
        runs_on: json!(match leg.platform.as_deref() {
            Some("linux/aarch64") => "ubuntu-24.04-arm",
            Some("linux/x86_64") => "ubuntu-latest",
            _ => &leg.runner,
        }),
        needs: Vec::new(),
        if_text: None,
        steps: (0..proofs.len())
            .map(|i| StepSpec::Traced {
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
    let source = VerifiedJob {
        record: JobRecord {
            created: proofs.iter().map(|proof| proof.created).min().unwrap_or(0),
            started: 0,
            status: Some(RecordStatus::Passed),
            failed: None,
            actions: BTreeMap::new(),
            commit: Some(commit.to_owned()),
            host: BTreeMap::new(),
            event_path: ctx.event_path.clone(),
            run: run_id,
            steps,
            attest: None,
            workflow_ref: None,
            job_workflow_ref: None,
        },
        restore_safe: leg.restore_safe,
        recorded_on,
    };
    let decision = eval::with_verified_job(&spec, ctx, &source);
    decision.skip.then_some(()).ok_or(decision.detail)
}

/// A developer records on a whole checkout, so a signed pass also counts against
/// the whole tree where the leg's sparse checkout rules it out.
fn evaluate_signed(
    ctx: &mut PlanCtx<'_>,
    workflow: &Workflow,
    job: &str,
    leg: &Leg,
    proofs: &[Proof],
    commit: &str,
    recorded_on: (String, String),
) -> Result<(), String> {
    let compare = |ctx: &mut PlanCtx<'_>| {
        let source = Some(recorded_on.clone());
        evaluate(ctx, workflow, job, leg, proofs, commit, None, source)
    };
    compare(ctx).or_else(|reason| {
        let Some(checkout) = ctx.tree.checkout().cloned() else {
            return Err(reason);
        };
        ctx.tree.set_checkout(None);
        let whole = compare(ctx);
        ctx.tree.set_checkout(Some(checkout));
        whole
    })
}

struct Record {
    reference: String,
    statement: Statement,
    proof: Vec<u8>,
}

/// The records whose signature and binding check out, by command key.
pub(super) struct Offers {
    pub policy: Policy,
    records: BTreeMap<String, Vec<Record>>,
    /// `(signer, command key, seconds)` of records that could not be read. One
    /// may report a failure, so it cancels as a failure would.
    unreadable: Vec<(String, String, u64)>,
}

/// The signer, command key and time a record's ref names.
fn ref_parts(reference: &str) -> Option<(&str, &str, u64)> {
    let mut parts = reference.strip_prefix(signed::REF_ROOT)?.split('/');
    let (signer, key, leaf) = (parts.next()?, parts.next()?, parts.next()?);
    Some((signer, key, leaf.split_once('-')?.0.parse().ok()?))
}

/// The signed passes that proved a skipped leg, one per command.
pub(super) struct Signed {
    pub commands: Vec<SignedBy>,
    pub durations: Vec<Option<u64>>,
}

/// Who proved one command, and the ref that holds the record.
#[derive(serde::Serialize)]
pub(super) struct SignedBy {
    pub signer: String,
    pub key_id: String,
    #[serde(rename = "ref")]
    pub reference: String,
    pub os: String,
    pub arch: String,
    pub finished: u64,
}

impl Offers {
    /// `open` decrypts one sealed record; only the relay can.
    pub(super) fn fetch(
        policy: Policy,
        remote: &PassRemote,
        wanted: &BTreeSet<String>,
        deadline: Instant,
        mut left: u64,
        open: impl Fn(&str, &[u8]) -> Option<Vec<u8>>,
    ) -> Result<Self, String> {
        let trusted = policy.trusted();
        let signers: Vec<&str> = trusted.keys().map(String::as_str).collect();
        let oldest = (now_ns() / BILLION).saturating_sub(policy.max_age()?);
        let mut records: BTreeMap<String, Vec<Record>> = BTreeMap::new();
        let mut unreadable = Vec::new();
        let mut fetched = remote.records(&signers, wanted, oldest, PER_KEY)?;
        // Newest first, so the size limit keeps the newest passes.
        fetched.sort_by_key(|(reference, _)| {
            std::cmp::Reverse(ref_parts(reference).map(|(_, _, seconds)| seconds))
        });
        for (reference, sealed) in fetched {
            // Stopping early could leave a pass without the failure that cancels it.
            if Instant::now() >= deadline {
                return Err("planning time exhausted".into());
            }
            let Some((id, key, seconds)) = ref_parts(&reference) else {
                continue;
            };
            let Some(signer) = trusted.get(id) else {
                continue;
            };
            let verified = open(&reference, &sealed)
                .ok_or_else(|| "cannot decrypt".to_string())
                .and_then(|plaintext| signed::verify(&plaintext, &reference, &signer.1));
            match verified {
                Ok((statement, mut proof)) => {
                    // A failure only cancels; it needs no proof.
                    if !statement.passed {
                        proof = Vec::new();
                    }
                    let Some(rest) = left.checked_sub(proof.len() as u64) else {
                        eprintln!("stoop: ignoring {reference}: the signed proofs are too large");
                        continue;
                    };
                    left = rest;
                    records
                        .entry(statement.key.clone())
                        .or_default()
                        .push(Record {
                            reference,
                            statement,
                            proof,
                        })
                }
                Err(error) => {
                    eprintln!("stoop: ignoring {reference}: {}", run::safe(&error));
                    unreadable.push((id.to_owned(), key.to_owned(), seconds));
                }
            }
        }
        // The last record may be the one that ran out of time.
        if Instant::now() >= deadline {
            return Err("planning time exhausted".into());
        }
        for found in records.values_mut() {
            found.sort_by_key(|record| std::cmp::Reverse(record.statement.finished_ns));
        }
        drop(trusted);
        Ok(Self {
            policy,
            records,
            unreadable,
        })
    }

    /// Passes for a key, newest first. A signer's later failure cancels their passes.
    fn passes(&self, key: &str) -> impl Iterator<Item = &Record> {
        let records = self.records.get(key).map_or(&[][..], Vec::as_slice);
        let key = key.to_owned();
        records.iter().filter(move |record| {
            record.statement.passed
                && !records.iter().any(|other| {
                    !other.statement.passed
                        && other.statement.signer == record.statement.signer
                        && other.statement.finished_ns >= record.statement.finished_ns
                })
                && !self.unreadable.iter().any(|(signer, other, seconds)| {
                    *signer == record.statement.signer
                        && *other == key
                        && *seconds >= record.statement.finished_ns / BILLION
                })
        })
    }

    /// Prove every command of a leg from signed passes. `None` when none was offered.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn prove(
        &self,
        admission: &Admission<'_>,
        ctx: &mut PlanCtx<'_>,
        store: &Store,
        job: &str,
        leg: &Leg,
        environments: &BTreeMap<String, CommandEnvironment>,
        deadline: Instant,
    ) -> Option<Result<Signed, String>> {
        if leg
            .commands
            .iter()
            .all(|key| !self.records.contains_key(key))
        {
            return None;
        }
        // A store of its own, so nothing admitted here is ever published again.
        let mut scratch = PlanCtx {
            tree: &mut *ctx.tree,
            proofs: store,
            jobs: ctx.jobs,
            check: ctx.check,
            now: ctx.now,
            max_age: ctx.max_age,
            github_vars: ctx.github_vars.clone(),
            salt: ctx.salt.clone(),
            event_path: ctx.event_path.clone(),
            event: ctx.event.clone(),
            explain: false,
            prefilter: ctx.prefilter,
            protected_from_git: ctx.protected_from_git,
        };
        let mut proofs = Vec::new();
        let mut wall_ns = 0_u64;
        let mut commands = Vec::new();
        let mut refusal = "no current signed pass".to_string();
        for (i, key) in leg.commands.iter().enumerate() {
            let Some(environment) = environments.get(key) else {
                return Some(Err("no job environment".into()));
            };
            let found = self.passes(key).find(|record| {
                if Instant::now() >= deadline {
                    refusal = "planning time exhausted".into();
                    return false;
                }
                let proven = admission
                    .admit(
                        scratch.tree,
                        job,
                        leg,
                        i,
                        environment,
                        &record.statement,
                        &record.proof,
                    )
                    .and_then(|proof| {
                        runner::within_job(
                            &admission.workflow.root["jobs"][job],
                            leg,
                            wall_ns + record.statement.wall_ns(),
                        )?;
                        proofs.push(proof);
                        let source = (record.statement.os.clone(), record.statement.arch.clone());
                        evaluate_signed(
                            &mut scratch,
                            admission.workflow,
                            job,
                            leg,
                            &proofs,
                            &record.statement.commit,
                            source,
                        )
                        .inspect_err(|_| {
                            proofs.pop();
                        })
                    });
                proven.map_err(|reason| refusal = reason).is_ok()
            });
            let Some(record) = found else {
                return Some(Err(refusal));
            };
            wall_ns += record.statement.wall_ns();
            let signer = self
                .policy
                .trusted()
                .get(&record.statement.signer)
                .map(|(name, _, _)| (*name).to_owned())?;
            commands.push(SignedBy {
                signer,
                key_id: record.statement.signer.clone(),
                reference: record.reference.clone(),
                os: record.statement.os.clone(),
                arch: record.statement.arch.clone(),
                finished: record.statement.finished_ns / BILLION,
            });
        }
        (!commands.is_empty()).then(|| {
            Ok(Signed {
                commands,
                durations: proofs.iter().map(|proof| proof.duration_ms).collect(),
            })
        })
    }
}

/// Names set where the legs run: the planner's environment without what only the
/// plan step declares.
pub(super) fn set_in_ci(workflow: &Workflow, plan_job: &str) -> BTreeSet<String> {
    let declared: BTreeSet<&str> = workflow.root["jobs"][plan_job]["steps"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|step| step["id"] == "plan")
        .filter_map(|step| step["env"].as_object())
        .flat_map(|env| env.keys().map(String::as_str))
        .collect();
    std::env::vars_os()
        .filter_map(|(name, _)| name.into_string().ok())
        .filter(|name| !declared.contains(name.as_str()))
        .collect()
}

/// The authorization Git needs for a private repository, from the plan step's token.
fn github_header() -> Option<String> {
    let token = run::env_str("GH_TOKEN").or_else(|| run::env_str("GITHUB_TOKEN"))?;
    Some(format!(
        "AUTHORIZATION: basic {}",
        signed::base64(format!("x-access-token:{token}").as_bytes())
    ))
}

/// The signed passes offered to one plan.
pub(super) struct Planner {
    offers: Offers,
    // Proofs admitted here live only as long as the plan, so the relay never
    // publishes them as managed passes.
    store: Store,
    _scratch: crate::sys::CheckScratch,
}

impl Planner {
    /// `None` when the committed tree has no policy file, or nothing can be read.
    pub(super) fn open(
        tree: &mut GitTree,
        client: &Client,
        wanted: &BTreeSet<String>,
        deadline: Instant,
    ) -> Option<Self> {
        let recipient = client.signed_recipient(deadline)?;
        // The public half a policy needs to name this repository's CI.
        eprintln!("stoop: signed pass recipient {recipient}");
        tree.entry(signed::POLICY_PATH)?;
        Self::fetch(client, &recipient, wanted, deadline)
            .inspect_err(|error| {
                eprintln!("stoop: signed passes unavailable: {}", run::safe(error))
            })
            .ok()
    }

    fn fetch(
        client: &Client,
        recipient: &str,
        wanted: &BTreeSet<String>,
        deadline: Instant,
    ) -> Result<Self, String> {
        let repository = run::env_str("GITHUB_REPOSITORY").ok_or("missing repository")?;
        let mut url = format!("https://github.com/{repository}.git");
        let mut header = github_header();
        // Tests serve the repository from a local bare one.
        if let Some(local) = cfg!(debug_assertions)
            .then(|| run::env_str("STOOP_TEST_PASS_REMOTE"))
            .flatten()
        {
            url = local;
            header = None;
        }
        let remote = PassRemote::open(
            &url,
            header,
            deadline.saturating_duration_since(Instant::now()),
        )?;
        let policy = Policy::parse(
            &remote.default_branch_file(signed::POLICY_PATH)?,
            &repository,
        )?;
        if signed::encode_key("x25519", &policy.recipient()?) != recipient {
            return Err("the policy names another recipient".into());
        }
        let name = policy.repository.clone();
        let offers = Offers::fetch(
            policy,
            &remote,
            wanted,
            deadline,
            MAX_EXPANDED,
            |reference, sealed| client.open_signed(&name, reference, sealed, deadline),
        )?;
        let scratch = crate::sys::CheckScratch::new()?;
        Ok(Self {
            offers,
            store: Store::new(scratch.0.clone()),
            _scratch: scratch,
        })
    }

    /// The variables a pass is compared against: what this runner sets, and what
    /// the policy says runners set, which is all a recording machine knows.
    pub(super) fn set_in_ci(&self, found: BTreeSet<String>) -> BTreeSet<String> {
        let listed = &self.offers.policy.runner_variables;
        let unlisted: Vec<&str> = found
            .iter()
            .map(String::as_str)
            .filter(|name| !runner::accounted_for(name) && !listed.contains(*name))
            .collect();
        if !unlisted.is_empty() {
            eprintln!(
                "stoop: add these to runner_variables in {}, or `stoop pass record` may claim \
                 a skip this plan refuses: {}",
                signed::POLICY_PATH,
                run::safe(&unlisted.join(" "))
            );
        }
        found.into_iter().chain(listed.iter().cloned()).collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn prove(
        &self,
        workflow: &Workflow,
        scope: &str,
        set_in_ci: &BTreeSet<String>,
        ctx: &mut PlanCtx<'_>,
        job: &str,
        leg: &Leg,
        environments: &BTreeMap<String, CommandEnvironment>,
        deadline: Instant,
    ) -> Option<Result<Signed, String>> {
        let salt = ctx.salt.clone();
        let admission = Admission {
            policy: &self.offers.policy,
            workflow,
            scope,
            salt: salt.as_deref(),
            now_ns: now_ns(),
            set_in_ci,
        };
        self.offers.prove(
            &admission,
            ctx,
            &self.store,
            job,
            leg,
            environments,
            deadline,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::time::Duration;

    fn record(signer: &str, passed: bool, finished_ns: u64) -> Record {
        Record {
            reference: format!("{signer}-{finished_ns}"),
            statement: Statement {
                schema: Statement::schema(),
                repository: "owner/repo".into(),
                recipient: String::new(),
                signer: signer.into(),
                leg: "unit/unit".into(),
                key: "sh-1".into(),
                environment: String::new(),
                os: "macos".into(),
                arch: "aarch64".into(),
                portable: true,
                tools: BTreeMap::new(),
                native: Vec::new(),
                proof_version: 0,
                proof_blake3: String::new(),
                commit: String::new(),
                started_ns: finished_ns,
                finished_ns,
                passed,
            },
            proof: Vec::new(),
        }
    }

    #[test]
    fn a_later_failure_cancels_only_that_signers_earlier_passes() {
        let policy = Policy::parse(
            format!(
                "version=1\nrepository='owner/repo'\nrecipient='{}'\nworkflow='w'\n[signers.a]\nkey='{}'\nlegs=['*']\n",
                signed::encode_key("x25519", &[1; 32]),
                signed::encode_key("ed25519", &[2; 32]),
            )
            .as_bytes(),
            "owner/repo",
        )
        .unwrap();
        let offers = Offers {
            policy,
            unreadable: Vec::new(),
            records: BTreeMap::from([(
                "sh-1".to_owned(),
                vec![
                    record("a", true, 9),
                    record("a", false, 7),
                    record("b", true, 6),
                    record("a", true, 5),
                ],
            )]),
        };
        let passes: Vec<&str> = offers
            .passes("sh-1")
            .map(|record| record.reference.as_str())
            .collect();
        assert_eq!(passes, ["a-9", "b-6"]);
    }

    /// The reason a `seconds` long recording of `unit` is refused under a policy
    /// for `check.yml`. A statement that passes every check before the proof is
    /// read is refused as "unreadable or outdated proof".
    fn refusal(path: &str, seconds: u64) -> String {
        let workflow = crate::gha::workflow::parse(
            path,
            "on: push\njobs:\n  unit:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - name: Test\n        timeout-minutes: 1\n        shell: stoop sh {0}\n        run: cat input\n",
        )
        .unwrap();
        let entries = super::super::model::planning_inventory(
            &workflow,
            "plan",
            &Default::default(),
            None,
            &Default::default(),
            &Default::default(),
        )
        .unwrap();
        let leg = &entries[0].legs[0];
        let recipient = signed::encode_key("x25519", &[1; 32]);
        let key = signed::encode_key("ed25519", &[2; 32]);
        let policy = Policy::parse(
            format!(
                "version=1\nrepository='owner/repo'\nrecipient='{recipient}'\nworkflow='.github/workflows/check.yml'\n[signers.a]\nkey='{key}'\nlegs=['*']\n"
            )
            .as_bytes(),
            "owner/repo",
        )
        .unwrap();
        let signer = policy.trusted().into_keys().next().unwrap();
        let finished = now_ns();
        let mut statement = record(&signer, true, finished).statement;
        statement.recipient = recipient;
        statement.started_ns = finished - seconds * BILLION;
        statement.key = leg.commands[0].clone();
        statement.environment = "je".into();
        let environment = CommandEnvironment {
            sparse: None,
            digest: "je".into(),
            declared: BTreeMap::new(),
            written: BTreeSet::new(),
        };
        let mut tree = GitTree::load(std::path::Path::new(env!("CARGO_MANIFEST_DIR")), "HEAD")
            .expect("the source checkout");
        Admission {
            policy: &policy,
            workflow: &workflow,
            scope: "scope",
            salt: None,
            now_ns: finished,
            set_in_ci: &BTreeSet::new(),
        }
        .admit(&mut tree, "unit", leg, 0, &environment, &statement, b"")
        .unwrap_err()
    }

    #[cfg(unix)]
    #[test]
    fn a_record_that_cannot_be_read_cancels_and_proofs_are_bounded() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let origin = crate::sys::CheckScratch::new().unwrap();
        let url = origin.0.to_str().unwrap();
        assert!(std::process::Command::new("git")
            .args(["init", "--quiet", "--bare", url])
            .status()
            .unwrap()
            .success());
        let der = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(der.as_ref()).unwrap();
        let policy = || {
            Policy::parse(
                format!(
                    "version=1\nrepository='owner/repo'\nrecipient='{}'\nworkflow='w'\n[signers.a]\nkey='{}'\nlegs=['*']\n",
                    signed::encode_key("x25519", &[1; 32]),
                    signed::encode_key("ed25519", pair.public_key().as_ref()),
                )
                .as_bytes(),
                "owner/repo",
            )
            .unwrap()
        };
        let id = policy().trusted().into_keys().next().unwrap();
        let remote = PassRemote::open(url, None, Duration::from_secs(30)).unwrap();
        let base = now_ns() / BILLION - 100;
        let publish = |key: &str, after: u64, passed: bool| {
            let proof = vec![b'p'; 100];
            let mut statement = record(&id, passed, (base + after) * BILLION).statement;
            statement.key = key.into();
            statement.proof_blake3 = blake3::hash(&proof).to_hex().to_string();
            let (reference, bytes) = signed::sign(&statement, &proof, &pair).unwrap();
            remote.publish(&reference, &bytes).unwrap();
            reference
        };
        publish("sh-old", 10, true);
        publish("sh-new", 20, true);
        publish("sh-cancelled", 30, true);
        let unreadable = publish("sh-cancelled", 40, false);
        let wanted = ["sh-old", "sh-new", "sh-cancelled"]
            .map(str::to_owned)
            .into();
        let fetch = |deadline: Instant| {
            Offers::fetch(
                policy(),
                &remote,
                &wanted,
                deadline,
                // Room for two of the three proofs; `sh-old` is the oldest.
                250,
                |reference, sealed| (reference != unreadable).then(|| sealed.to_vec()),
            )
        };
        let offers = fetch(Instant::now() + Duration::from_secs(30)).unwrap();
        assert_eq!(offers.passes("sh-new").count(), 1);
        assert_eq!(offers.passes("sh-old").count(), 0);
        assert_eq!(offers.passes("sh-cancelled").count(), 0);
        assert!(fetch(Instant::now()).is_err());
    }

    #[test]
    fn a_pass_counts_only_in_the_policys_workflow() {
        assert_eq!(
            refusal(".github/workflows/check.yml", 5),
            "unreadable or outdated proof"
        );
        assert_eq!(
            refusal(".github/workflows/other.yml", 5),
            "the policy covers another workflow"
        );
    }

    #[test]
    fn a_recording_near_the_time_limit_is_refused() {
        let reason = refusal(".github/workflows/check.yml", 31);
        assert!(reason.contains("step's 1 minute limit"), "{reason}");
    }
}

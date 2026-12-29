//! `stoop pass`: run a CI leg's commands in a clean clone of the current commit,
//! sign what they observed and publish it for the planner.
use super::{
    environment::{self, CommandEnvironment},
    model::{self, Entry, Leg},
    signed::{declared_value, leg_ref, now_ns, Admission},
};
use crate::{
    gha::workflow::{self, Workflow},
    gittree::GitTree,
    job::JobStore,
    plan::{
        eval::{PlanCtx, Prefilter},
        spec::Unverified,
    },
    proof::{self, Proof, Store},
    run,
    signed::{self, Policy, Statement},
    sync::PassRemote,
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

const HELP: &str = "stoop pass keygen\nstoop pass record JOB/LEG... [--all] [--publish]\nstoop pass status\n\n`record` runs the leg's commands in a clean clone of HEAD and prints whether CI would skip them.\nThe default branch's .stoop-passes.toml names the trusted keys and the platform independent legs.";
const REMOTE_BUDGET: Duration = Duration::from_secs(120);

fn git(dir: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .map_err(|_| "cannot run git")?;
    if !output.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args[0],
            run::safe(String::from_utf8_lossy(&output.stderr).trim())
        ));
    }
    String::from_utf8(output.stdout)
        .map(|text| text.trim_end().to_owned())
        .map_err(|_| "git printed bytes that are not UTF-8".into())
}

/// `owner/name` from the last two parts of a remote URL, in any of Git's forms.
fn repository_of(url: &str) -> Result<String, String> {
    let url = url.trim_end_matches('/');
    let url = url.strip_suffix(".git").unwrap_or(url);
    let mut parts = url.rsplit(['/', ':']);
    let repository = match (parts.next(), parts.next()) {
        (Some(name), Some(owner)) => format!("{owner}/{name}"),
        _ => String::new(),
    };
    environment::valid_repository(&repository)
        .then_some(repository)
        .ok_or_else(|| "cannot read owner/name from the origin URL".into())
}

/// The checkout, its origin, the default branch's policy and this machine's key.
struct Session {
    root: PathBuf,
    remote: PassRemote,
    policy: Policy,
    key: Ed25519KeyPair,
}

impl Session {
    fn open() -> Result<Self, String> {
        let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
        let root = PathBuf::from(git(&cwd, &["rev-parse", "--show-toplevel"])?);
        let url = git(&root, &["remote", "get-url", "origin"])?;
        let repository = repository_of(&url)?;
        let remote = PassRemote::open(&url, None, REMOTE_BUDGET)?;
        let policy = Policy::parse(
            &remote.default_branch_file(signed::POLICY_PATH)?,
            &repository,
        )?;
        let key = crate::check::signing_key(&root)?;
        Ok(Self {
            root,
            remote,
            policy,
            key,
        })
    }

    fn key_id(&self) -> String {
        signed::key_id(self.key.public_key().as_ref())
    }

    /// The leg patterns the policy trusts this key for.
    fn patterns(&self) -> Result<Vec<String>, String> {
        let id = self.key_id();
        self.policy
            .trusted()
            .get(&id)
            .map(|(_, _, legs)| legs.to_vec())
            .ok_or_else(|| {
                format!(
                    "the default branch's {} does not trust your key; add it under [signers.NAME]: key = \"{}\"",
                    signed::POLICY_PATH,
                    signed::encode_key("ed25519", self.key.public_key().as_ref())
                )
            })
    }
}

/// The workflow's inventory in a clean clone of the commit, as the planner sees it.
struct Clean {
    // Dropped last: the clone and everything installed in it go with it.
    scratch: crate::sys::CheckScratch,
    repo: PathBuf,
    sha: String,
    workflow: Workflow,
    args: environment::PlanArgs,
    entries: Vec<Entry>,
    setup: Vec<environment::TreeEntry>,
    scope: String,
}

fn prepare(commands: &[Vec<String>], repo: &Path) -> Result<(), String> {
    for argv in commands {
        let (program, rest) = argv.split_first().ok_or("empty prepare command")?;
        eprintln!("stoop: preparing: {}", run::safe(&argv.join(" ")));
        if !Command::new(program)
            .args(rest)
            .current_dir(repo)
            .status()
            .map_err(|e| format!("cannot run {program}: {e}"))?
            .success()
        {
            return Err(format!("prepare command failed: {program}"));
        }
    }
    Ok(())
}

impl Clean {
    fn new(session: &Session) -> Result<Self, String> {
        if !git(&session.root, &["status", "--porcelain"])?.is_empty() {
            return Err("commit your changes first: a pass describes a commit".into());
        }
        let sha = git(&session.root, &["rev-parse", "HEAD"])?;
        let scratch = crate::sys::CheckScratch::new()?;
        let repo = scratch.0.join("repo");
        fs::create_dir(&repo).map_err(|e| e.to_string())?;
        git(&repo, &["init", "--quiet"])?;
        let source = session.root.to_str().ok_or("checkout path is not UTF-8")?;
        git(
            &repo,
            &[
                "fetch",
                "--quiet",
                "--no-tags",
                "--update-shallow",
                "--",
                source,
                "HEAD",
            ],
        )?;
        git(&repo, &["merge", "--quiet", "--ff-only", "FETCH_HEAD"])?;
        // The same origin the runner's checkout has, so both derive one scope.
        let origin = format!("https://github.com/{}", session.policy.repository);
        git(&repo, &["remote", "add", "origin", &origin])?;

        let path = &session.policy.workflow;
        let text = fs::read_to_string(repo.join(path)).map_err(|_| "cannot read the workflow")?;
        let workflow = workflow::parse(path, &text)?;
        let (mut args, setup_paths) =
            environment::plan_args(&workflow).ok_or("the workflow has no readable plan step")?;
        args.root = repo.clone();
        std::env::set_current_dir(&repo).map_err(|e| e.to_string())?;
        prepare(&session.policy.prepare.inventory, &repo)?;
        let mut matrices = BTreeMap::new();
        for matrix in &args.matrices {
            model::add_matrix(&mut matrices, matrix)?;
        }
        let scope = run::shared_scope(&repo, &scratch.0.join("store"))
            .ok_or("cannot derive the repository scope")?;
        let entries = model::planning_inventory(
            &workflow,
            &args.plan,
            &matrices,
            Some(&scope),
            &args.runners,
            &args.neutral,
        )?;
        let setup = environment::tree_entries(&repo, &sha, &setup_paths)
            .ok_or("setup inputs unavailable")?;
        // The overlay cannot mount over a folder this process is working in.
        std::env::set_current_dir(&scratch.0).map_err(|e| e.to_string())?;
        Ok(Self {
            scratch,
            repo,
            sha,
            workflow,
            args,
            entries,
            setup,
            scope,
        })
    }

    fn legs(&self) -> impl Iterator<Item = (&str, &Leg)> {
        self.entries
            .iter()
            .filter(|entry| entry.gated && entry.reason.is_none())
            .flat_map(|entry| {
                entry
                    .legs
                    .iter()
                    .filter(|leg| leg.unresolved.is_none())
                    .map(move |leg| (entry.id.as_str(), leg))
            })
    }
}

fn host() -> (&'static str, &'static str) {
    (std::env::consts::OS, std::env::consts::ARCH)
}

/// The file `PATH` gives for a program name.
fn which(name: &str, repo: &Path) -> Option<PathBuf> {
    if name.contains('/') {
        return fs::canonicalize(repo.join(name)).ok();
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(name))
        .find(|path| path.is_file())
        .and_then(|path| fs::canonicalize(path).ok())
}

fn tool_versions(
    policy: &Policy,
    wanted: &BTreeSet<&String>,
    repo: &Path,
) -> Result<BTreeMap<String, String>, String> {
    wanted
        .iter()
        .map(|&name| {
            let tool = policy.tools.get(name).ok_or("unknown tool")?;
            let (program, rest) = tool.version.split_first().ok_or("empty version command")?;
            let output = Command::new(program)
                .args(rest)
                .current_dir(repo)
                .output()
                .map_err(|_| format!("{name} is not installed"))?;
            let found = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            if !output.status.success() || found != tool.expect {
                return Err(format!(
                    "{name} is {}, CI uses {}; put that version first on PATH",
                    run::safe(&found),
                    tool.expect
                ));
            }
            Ok((name.clone(), found))
        })
        .collect()
}

/// One command of a leg, run where nothing but the job's own declarations are set.
struct Recording<'a> {
    session: &'a Session,
    clone: &'a Clean,
    job: &'a str,
    leg: &'a Leg,
    index: usize,
    environment: &'a CommandEnvironment,
    versions: &'a BTreeMap<String, String>,
}

impl Recording<'_> {
    fn portable(&self) -> bool {
        let (os, arch) = host();
        self.leg.platform != Some(format!("{os}/{arch}"))
    }

    /// Run it; `Ok(None)` when it passed but stoop stored no proof.
    fn run(&self, dir: &Path) -> Result<(bool, Option<Proof>), String> {
        let leg = self.leg;
        let script = leg
            .scripts
            .get(self.index)
            .and_then(Option::as_ref)
            .ok_or("only `stoop sh` steps can be recorded")?;
        for name in ["home", "tmp", "runner-temp", "store"] {
            fs::create_dir_all(dir.join(name)).map_err(|e| e.to_string())?;
        }
        let body = dir.join("script.sh");
        fs::write(&body, &script.body).map_err(|e| e.to_string())?;
        let mut command = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
        command
            .arg("sh")
            .args(&script.flags)
            .arg(&body)
            .current_dir(self.clone.repo.join(&leg.directories[self.index]))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir.join("home"))
            .env("TMPDIR", dir.join("tmp"))
            .env("LANG", "C.UTF-8")
            .env("CI", "true")
            .env("DO_NOT_TRACK", "1")
            .env("GITHUB_WORKSPACE", &self.clone.repo)
            .env("RUNNER_TEMP", dir.join("runner-temp"))
            .env("STOOP_STORE", dir.join("store"));
        for (name, raw) in &self.environment.declared {
            if !name.starts_with("STOOP_") {
                if let Some(value) = declared_value(leg, raw) {
                    command.env(name, value);
                }
            }
        }
        if let Some(matrix) = &leg.dimension {
            command.env("STOOP_MATRIX", matrix);
        }
        if self.portable() {
            command.env("STOOP_PORTABLE", self.allowed(dir)?);
        }
        let passed = command
            .status()
            .map_err(|e| format!("cannot run stoop sh: {e}"))?
            .success();
        let proof = Store::new(dir.join("store"))
            .load(&leg.commands[self.index])
            .into_iter()
            .next();
        Ok((passed, proof))
    }

    /// The list of programs the portable sandbox lets the command start.
    fn allowed(&self, dir: &Path) -> Result<PathBuf, String> {
        let policy = &self.session.policy;
        let entry = policy
            .portable
            .get(&leg_ref(self.job, self.leg))
            .ok_or("the leg is not declared platform independent")?;
        let mut list = String::new();
        let tools = entry
            .tools
            .iter()
            .filter_map(|name| policy.tools.get(name)?.version.first());
        for program in entry.host_tools.iter().chain(tools) {
            let path = which(program, &self.clone.repo)
                .ok_or_else(|| format!("{program} is not on PATH"))?;
            list.push_str(path.to_str().ok_or("a tool path is not UTF-8")?);
            list.push('\n');
        }
        let file = dir.join("allowed");
        fs::write(&file, list).map_err(|e| e.to_string())?;
        Ok(file)
    }

    /// Would the planner accept this proof for this commit?
    fn verdict(&self, statement: &Statement, bytes: &[u8], dir: &Path) -> Result<(), String> {
        let set_in_ci = BTreeSet::from(["CI".to_owned()]);
        let salt = run::env_salt();
        let proof = Admission {
            policy: &self.session.policy,
            workflow: &self.clone.workflow,
            scope: &self.clone.scope,
            salt: salt.as_deref(),
            now_ns: now_ns(),
            set_in_ci: &set_in_ci,
        }
        .admit(
            self.job,
            self.leg,
            self.index,
            self.environment,
            statement,
            bytes,
        )?;
        // Only the command at hand: earlier commands of the leg were checked on their own.
        let mut one = self.leg.clone();
        one.commands = vec![self.leg.commands[self.index].clone()];
        one.max_ages = vec![self.leg.max_ages[self.index]];
        one.ignores = vec![self.leg.ignores[self.index].clone()];
        let mut tree = GitTree::load(&self.clone.repo, "HEAD").map_err(|e| e.0)?;
        let proofs = Store::new(dir.join("verdict"));
        let jobs = JobStore::new(dir.join("verdict"));
        let mut ctx = PlanCtx {
            tree: &mut tree,
            proofs: &proofs,
            jobs: &jobs,
            check: &Unverified,
            now: proof::now(),
            max_age: run::DEFAULT_MAX_AGE,
            github_vars: BTreeMap::from([("CI".to_owned(), "true".to_owned())]),
            salt,
            event_path: Some("/dev/null".into()),
            event: None,
            explain: false,
            prefilter: Prefilter::On,
            protected_from_git: true,
        };
        super::signed::evaluate(
            &mut ctx,
            &self.clone.workflow,
            self.job,
            &one,
            &[proof],
            &self.clone.sha,
            None,
            Some((statement.os.clone(), statement.arch.clone())),
        )
    }

    /// Record one command and report it. `false` when CI would still run it.
    fn record(&self, dir: &Path, publish: bool) -> Result<bool, String> {
        let name = leg_ref(self.job, self.leg);
        let policy = &self.session.policy;
        let started_ns = now_ns();
        let (passed, proof) = self.run(dir)?;
        let bytes = match (&proof, passed) {
            (Some(proof), true) => proof.shared_bytes(&[], None),
            (None, true) => {
                eprintln!("stoop: {name}: passed, but nothing was recorded; nothing published");
                return Ok(false);
            }
            (_, false) => Vec::new(),
        };
        let (os, arch) = host();
        let statement = Statement {
            schema: Statement::schema(),
            repository: policy.repository.clone(),
            recipient: signed::encode_key("x25519", &policy.recipient()?),
            signer: self.session.key_id(),
            leg: name.clone(),
            key: self.leg.commands[self.index].clone(),
            environment: self.environment.digest.clone(),
            os: os.into(),
            arch: arch.into(),
            portable: self.portable(),
            tools: self.versions.clone(),
            proof_version: crate::trace::version::PROOF_VERSION,
            proof_blake3: blake3::hash(&bytes).to_hex().to_string(),
            commit: self.clone.sha.clone(),
            started_ns,
            finished_ns: now_ns(),
            passed,
        };
        let verdict = if passed {
            self.verdict(&statement, &bytes, dir)
        } else {
            Err("the command failed".into())
        };
        match &verdict {
            Ok(()) => eprintln!("stoop: {name}: CI would skip this command"),
            Err(reason) => eprintln!("stoop: {name}: CI would run it: {}", run::safe(reason)),
        }
        // A failure is published too: it cancels this signer's earlier passes.
        if publish && (verdict.is_ok() || !passed) {
            let (reference, record) = signed::sign(&statement, &bytes, &self.session.key)?;
            let sealed =
                signed::seal(&policy.recipient()?, &policy.repository, &reference, record)?;
            self.session.remote.publish(&reference, &sealed)?;
            eprintln!("stoop: {name}: published {reference}");
        }
        Ok(verdict.is_ok())
    }
}

fn record(wanted: &BTreeSet<String>, all: bool, publish: bool) -> Result<bool, String> {
    let session = Session::open()?;
    let patterns = session.patterns()?;
    let original = std::env::current_dir().map_err(|e| e.to_string())?;
    let clone = Clean::new(&session)?;
    let result = (|| {
        let legs: Vec<(&str, &Leg)> = clone
            .legs()
            .filter(|(job, leg)| {
                let name = leg_ref(job, leg);
                wanted.contains(&name)
                    || all
                        && session.policy.portable.contains_key(&name)
                        && signed::leg_matches(&patterns, &name)
            })
            .collect();
        if let Some(missing) = wanted
            .iter()
            .find(|name| !legs.iter().any(|(job, leg)| leg_ref(job, leg) == **name))
        {
            return Err(format!("the workflow has no plannable leg {missing}"));
        }
        if legs.is_empty() {
            return Err("no leg to record".into());
        }
        let tools: BTreeSet<&String> = legs
            .iter()
            .filter_map(|(job, leg)| session.policy.portable.get(&leg_ref(job, leg)))
            .flat_map(|entry| &entry.tools)
            .collect();
        let versions = tool_versions(&session.policy, &tools, &clone.repo)?;
        prepare(&session.policy.prepare.setup, &clone.repo)?;
        let mut skipped = 0;
        let mut commands = 0;
        for (n, (job, leg)) in legs.iter().enumerate() {
            let environments = environment::for_leg(
                &clone.workflow,
                &clone.args,
                job,
                &leg.value,
                Some(&clone.scope),
                &clone.setup,
            )?;
            for index in 0..leg.commands.len() {
                commands += 1;
                let recording = Recording {
                    session: &session,
                    clone: &clone,
                    job,
                    leg,
                    index,
                    environment: environments
                        .get(&leg.commands[index])
                        .ok_or("no job environment")?,
                    versions: &versions,
                };
                match recording.record(&clone.scratch.0.join(format!("{n}-{index}")), publish) {
                    Ok(true) => skipped += 1,
                    Ok(false) => {}
                    Err(error) => eprintln!("stoop: {}: {}", leg_ref(job, leg), run::safe(&error)),
                }
            }
        }
        eprintln!("stoop: CI would skip {skipped} of {commands} recorded commands");
        Ok(skipped == commands)
    })();
    // The clone is removed from outside it.
    let _ = std::env::set_current_dir(original);
    if publish {
        let week_ago = now_ns() / 1_000_000_000 - 7 * 86_400;
        if let Err(error) = session.remote.prune(&session.key_id(), week_ago) {
            eprintln!("stoop: old records kept: {}", run::safe(&error));
        }
    }
    result
}

fn status() -> Result<bool, String> {
    let session = Session::open()?;
    println!(
        "key: {}",
        signed::encode_key("ed25519", session.key.public_key().as_ref())
    );
    println!("trusted for: {}", session.patterns()?.join(" "));
    println!(
        "published records: {}",
        session.remote.count(&session.key_id())?
    );
    Ok(true)
}

pub(crate) fn cmd(args: &[OsString]) -> i32 {
    let Some(args) = args
        .iter()
        .map(|arg| arg.to_str())
        .collect::<Option<Vec<_>>>()
    else {
        eprintln!("stoop pass: arguments must be UTF-8");
        return 2;
    };
    if args.iter().any(|arg| matches!(*arg, "--help" | "-h")) {
        println!("{HELP}");
        return 0;
    }
    let result = match args.split_first() {
        Some((&"keygen", [])) => std::env::current_dir()
            .map_err(|e| e.to_string())
            .and_then(|cwd| crate::check::keygen(&cwd))
            .map(|()| true),
        Some((&"status", [])) => status(),
        Some((&"record", rest)) => {
            let all = rest.contains(&"--all");
            let publish = rest.contains(&"--publish");
            let legs: BTreeSet<String> = rest
                .iter()
                .filter(|arg| !arg.starts_with("--"))
                .map(|arg| (*arg).to_owned())
                .collect();
            let unknown = rest
                .iter()
                .any(|arg| arg.starts_with("--") && !matches!(*arg, "--all" | "--publish"));
            if unknown || (legs.is_empty() && !all) {
                eprintln!("{HELP}");
                return 2;
            }
            record(&legs, all, publish)
        }
        _ => {
            eprintln!("{HELP}");
            return 2;
        }
    };
    match result {
        Ok(true) => 0,
        Ok(false) => 1,
        Err(error) => {
            eprintln!("stoop pass: {}", run::safe(&error));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_repository_is_named_by_the_last_two_parts_of_its_url() {
        for url in [
            "git@github.com:owner/repo.git",
            "https://github.com/owner/repo",
            "ssh://git@github.com/owner/repo.git/",
        ] {
            assert_eq!(super::repository_of(url).unwrap(), "owner/repo", "{url}");
        }
        assert!(super::repository_of("repo").is_err());
    }
}

//! `stoop pass`: run a CI leg's commands in a clean clone of the current commit,
//! sign what they observed and publish it for the planner.
use super::{
    environment::{self, CommandEnvironment},
    model::{self, Entry, Leg},
    runner,
    signed::{declared_value, leg_ref, now_ns, Admission},
};
use crate::{
    gha::workflow::{self, Workflow},
    gittree::GitTree,
    job::JobStore,
    overlay::confine::{self, Confine},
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
    process::{Child, Command, ExitStatus},
    time::{Duration, Instant},
};

const HELP: &str = "stoop pass keygen\nstoop pass record JOB/LEG... [--all] [--publish] [--limit 5m]\nstoop pass status\n\n`record` runs the leg's commands in a clean clone of HEAD and prints whether CI would skip them.\n`--limit` stops a leg that runs longer, and publishes nothing for it.\nThe default branch's .stoop-passes.toml names the trusted keys and the platform independent legs.";
/// How long a command has to stop after SIGTERM, which `stoop sh` passes on.
const STOP_GRACE: Duration = Duration::from_secs(10);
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

/// What a fresh checkout does not have, untracked and ignored, each collapsed to its topmost
/// folder.
fn untracked(repo: &Path) -> Result<BTreeSet<String>, String> {
    Ok(git(repo, &["ls-files", "-z", "--others", "--directory"])?
        .split_terminator('\0')
        .map(str::to_owned)
        .collect())
}

/// Puts the clone back as setup left it, so no leg reads what the inventory or an earlier leg
/// wrote and a CI job would not have.
fn restore(repo: &Path, after_setup: &BTreeSet<String>) -> Result<(), String> {
    git(repo, &["update-index", "-q", "--refresh"])?;
    git(repo, &["reset", "--quiet", "--hard"])?;
    for path in untracked(repo)?.difference(after_setup) {
        let path = repo.join(path);
        // A link is removed itself: `symlink_metadata` does not follow it.
        match fs::symlink_metadata(&path) {
            Ok(found) if found.is_dir() => fs::remove_dir_all(&path),
            Ok(_) => fs::remove_file(&path),
            Err(_) => continue,
        }
        .map_err(|e| format!("cannot restore the clone: {e}"))?;
    }
    Ok(())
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

/// A command that runs code from the branch: the inventory, the install and the
/// tool version checks. It gets none of the developer's environment, reads only
/// the system, the toolchains and the recording's folders, and writes only the
/// clone and `scratch`.
fn isolated(argv: &[String], repo: &Path, scratch: &Path) -> Result<Command, String> {
    let (program, rest) = argv.split_first().ok_or("empty prepare command")?;
    let (home, tmp) = (scratch.join("home"), scratch.join("tmp"));
    for folder in [&home, &tmp] {
        fs::create_dir_all(folder).map_err(|e| e.to_string())?;
    }
    let confinement = Confine {
        read: confine::toolchains(&which(program, repo).into_iter().collect::<Vec<_>>()),
        write: vec![repo.to_path_buf(), scratch.to_path_buf()],
    };
    let mut command = confinement.command(program)?;
    command
        .args(rest)
        .current_dir(repo)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("TMPDIR", tmp)
        .env("LANG", "C.UTF-8")
        .env("CI", "true")
        .env("COREPACK_ENABLE_DOWNLOAD_PROMPT", "0");
    Ok(command)
}

fn prepare(commands: &[Vec<String>], repo: &Path, scratch: &Path) -> Result<(), String> {
    for argv in commands {
        eprintln!("stoop: preparing: {}", run::safe(&argv.join(" ")));
        if !isolated(argv, repo, scratch)?
            .status()
            .map_err(|e| format!("cannot run {}: {e}", run::safe(&argv[0])))?
            .success()
        {
            return Err(format!("prepare command failed: {}", run::safe(&argv[0])));
        }
    }
    Ok(())
}

fn has_links(dir: &Path) -> std::io::Result<bool> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_symlink() || kind.is_dir() && has_links(&entry.path())? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Code from the branch ran in the clone and could have changed its Git
/// settings, which Git commands of this unconfined process would obey. Keep the
/// objects and rebuild the rest, and drop repositories planted above `directory`.
fn reseal(repo: &Path, sha: &str, origin: &str, directory: &str) -> Result<(), String> {
    let remove = |path: &Path| match fs::symlink_metadata(path) {
        Ok(found) if found.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(_) => Ok(()),
    };
    let mut nested = PathBuf::new();
    const REPLACED: &str = "the clone's .git folder was replaced";
    for part in Path::new(directory).components() {
        if let std::path::Component::Normal(part) = part {
            nested.push(part);
            // Removing through a link would delete another repository's files.
            if fs::symlink_metadata(repo.join(&nested)).is_ok_and(|found| found.is_symlink()) {
                return Err("the command's folder is a link".into());
            }
            remove(&repo.join(&nested).join(".git")).map_err(|e| e.to_string())?;
        }
    }
    let git_dir = repo.join(".git");
    if !fs::symlink_metadata(&git_dir).is_ok_and(|found| found.is_dir()) {
        return Err(REPLACED.into());
    }
    // The objects are kept, so nothing under them may lead elsewhere.
    let objects = git_dir.join("objects");
    if fs::symlink_metadata(&objects).is_ok_and(|found| found.is_dir())
        && has_links(&objects).map_err(|e| e.to_string())?
    {
        return Err(REPLACED.into());
    }
    for entry in fs::read_dir(&git_dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let folder = entry.file_type().is_ok_and(|kind| kind.is_dir());
        if entry.file_name() == "shallow" || entry.file_name() == "objects" && folder {
            continue;
        }
        remove(&entry.path()).map_err(|e| e.to_string())?;
    }
    remove(&git_dir.join("objects/info/alternates")).map_err(|e| e.to_string())?;
    git(repo, &["init", "--quiet"])?;
    git(repo, &["update-ref", "HEAD", sha])?;
    git(repo, &["read-tree", sha])?;
    git(repo, &["remote", "add", "origin", origin])?;
    Ok(())
}

impl Clean {
    fn new(session: &Session) -> Result<Self, String> {
        if !git(&session.root, &["status", "--porcelain"])?.is_empty() {
            return Err("commit your changes first: a pass describes a commit".into());
        }
        let sha = git(&session.root, &["rev-parse", "HEAD"])?;
        let scratch = crate::sys::CheckScratch::new()?;
        // Actions names the checkout, and its parent, after the repository.
        let name = session
            .policy
            .repository
            .rsplit('/')
            .next()
            .unwrap_or("repo");
        let repo = scratch.0.join("work").join(name).join(name);
        fs::create_dir_all(&repo).map_err(|e| e.to_string())?;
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
        prepare(
            &session.policy.prepare.inventory,
            &repo,
            &scratch.0.join("prepare"),
        )?;
        reseal(&repo, &sha, &origin, "")?;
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
        // The inventory's files exist only where the plan job runs, never where a leg does.
        git(&repo, &["clean", "--quiet", "--force", "-d"])?;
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
    scratch: &Path,
) -> Result<BTreeMap<String, String>, String> {
    wanted
        .iter()
        .map(|&name| {
            let tool = policy.tools.get(name).ok_or("unknown tool")?;
            let output = isolated(&tool.version, repo, scratch)?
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
    /// How long the leg's earlier commands took.
    earlier_ns: u64,
    /// When the leg is out of time.
    deadline: Option<Instant>,
}

/// Wait for `child`, stopping it at `deadline`; `None` when it was stopped.
fn wait_until(child: &mut Child, deadline: Option<Instant>) -> std::io::Result<Option<ExitStatus>> {
    let Some(deadline) = deadline else {
        return child.wait().map(Some);
    };
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    #[cfg(unix)]
    {
        // SAFETY: the child is not reaped yet, so its id is still its own.
        unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
        let stopped = Instant::now() + STOP_GRACE;
        while Instant::now() < stopped && child.try_wait()?.is_none() {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    let _ = child.kill();
    child.wait()?;
    Ok(None)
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
        for name in ["home", "tmp", "runner-temp"] {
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
            .env("GITHUB_WORKSPACE", &self.clone.repo)
            .env("RUNNER_TEMP", dir.join("runner-temp"))
            .env("STOOP_REPORT", "off")
            .env("STOOP_STORE", dir.join("store"));
        command.envs(runner::emulated(
            &self.clone.workflow,
            self.job,
            leg,
            &self.session.policy.repository,
        ));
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
        if let Some(salt) = std::env::var_os(run::SALT_VAR) {
            command.env(run::RECORD_SALT_VAR, salt);
        }
        if self.portable() {
            command.env("STOOP_PORTABLE", self.allowed(dir)?);
        }
        let passed = command
            .spawn()
            .and_then(|mut child| wait_until(&mut child, self.deadline))
            .map_err(|e| format!("cannot run stoop sh: {e}"))?
            // Stopped is not failed: publishing it would cancel a good pass.
            .ok_or("it ran past the time limit; nothing published")?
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
        let mut programs = Vec::new();
        for program in entry.host_tools.iter().chain(tools) {
            let path = which(program, &self.clone.repo)
                .ok_or_else(|| format!("{program} is not on PATH"))?;
            list.push_str(path.to_str().ok_or("a tool path is not UTF-8")?);
            list.push('\n');
            programs.push(path);
        }
        // The command reads what preparation installed, and writes beside its clone only here.
        let read = confine::toolchains(&programs)
            .into_iter()
            .chain([self.clone.scratch.0.join("prepare"), dir.join("script.sh")]);
        let write = ["home", "tmp", "runner-temp"].map(|name| dir.join(name));
        for (kind, path) in read
            .map(|path| ("read", path))
            .chain(write.into_iter().map(|path| ("write", path)))
        {
            let path = path.to_str().ok_or("a tool path is not UTF-8")?;
            list.push_str(&format!("{kind} {path}\n"));
        }
        for package in policy.native_packages() {
            list.push_str(&format!("native {package}\n"));
        }
        let file = dir.join("allowed");
        fs::write(&file, list).map_err(|e| e.to_string())?;
        Ok(file)
    }

    /// Would the planner accept this proof for this commit? `earlier` holds the
    /// accepted proofs of the leg's commands before this one.
    fn verdict(
        &self,
        earlier: &[Proof],
        statement: &Statement,
        bytes: &[u8],
        dir: &Path,
    ) -> Result<Proof, String> {
        if earlier.len() != self.index {
            return Err("an earlier command of the leg has no accepted pass".into());
        }
        let listed = &self.session.policy.runner_variables;
        let mut set_in_ci = listed.clone();
        set_in_ci.insert("CI".to_owned());
        let salt = run::env_salt();
        let mut tree = GitTree::load(&self.clone.repo, "HEAD").map_err(|e| e.0)?;
        let proof = Admission {
            policy: &self.session.policy,
            workflow: &self.clone.workflow,
            scope: &self.clone.scope,
            salt: salt.as_deref(),
            now_ns: now_ns(),
            set_in_ci: &set_in_ci,
        }
        .admit(
            &mut tree,
            self.job,
            self.leg,
            self.index,
            self.environment,
            statement,
            bytes,
        )?;
        runner::within_job(
            &self.clone.workflow.root["jobs"][self.job],
            self.leg,
            self.earlier_ns + statement.wall_ns(),
        )?;
        // The leg up to here, as the planner reads it: a later command is judged
        // with what the earlier ones read and wrote.
        let mut prefix = self.leg.clone();
        prefix.commands.truncate(self.index + 1);
        prefix.max_ages.truncate(self.index + 1);
        prefix.ignores.truncate(self.index + 1);
        let mut chain = earlier.to_vec();
        chain.push(proof.clone());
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
            &prefix,
            &chain,
            &self.clone.sha,
            None,
            Some((statement.os.clone(), statement.arch.clone())),
        )?;
        Ok(proof)
    }

    /// Record one command and report it: the proof CI would accept, if it would
    /// skip the command, and how long it took.
    fn record(
        &self,
        earlier: &[Proof],
        dir: &Path,
        publish: bool,
    ) -> Result<(Option<Proof>, u64), String> {
        let name = leg_ref(self.job, self.leg);
        let policy = &self.session.policy;
        let started_ns = now_ns();
        let (passed, proof) = self.run(dir)?;
        let bytes = match (&proof, passed) {
            (Some(proof), true) => proof.shared_bytes(&[], None),
            (None, true) => {
                eprintln!("stoop: {name}: passed, but nothing was recorded; nothing published");
                return Ok((None, 0));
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
            native: if self.portable() {
                policy.native_packages()
            } else {
                Vec::new()
            },
            proof_version: crate::trace::version::PROOF_VERSION,
            proof_blake3: blake3::hash(&bytes).to_hex().to_string(),
            commit: self.clone.sha.clone(),
            started_ns,
            finished_ns: now_ns(),
            passed,
        };
        let verdict = if passed {
            self.verdict(earlier, &statement, &bytes, dir)
        } else {
            Err("the command failed".into())
        };
        match &verdict {
            Ok(_) if policy.runner_variables.is_empty() => eprintln!(
                "stoop: {name}: accepted here, but CI may refuse it: the policy lists no \
                 runner_variables"
            ),
            Ok(_) => eprintln!("stoop: {name}: CI would skip this command"),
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
        Ok((verdict.ok(), statement.wall_ns()))
    }
}

fn record(
    wanted: &BTreeSet<String>,
    all: bool,
    publish: bool,
    limit: Option<Duration>,
) -> Result<bool, String> {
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
        // One leg the workflow cannot plan must not stop the others.
        let missing = wanted
            .iter()
            .filter(|name| !legs.iter().any(|(job, leg)| leg_ref(job, leg) == **name))
            .inspect(|name| {
                eprintln!(
                    "stoop: the workflow has no plannable leg {}",
                    run::safe(name)
                )
            })
            .count();
        if legs.is_empty() {
            return Err("no leg to record".into());
        }
        let tools: BTreeSet<&String> = legs
            .iter()
            .filter_map(|(job, leg)| session.policy.portable.get(&leg_ref(job, leg)))
            .flat_map(|entry| &entry.tools)
            .collect();
        let preparation = clone.scratch.0.join("prepare");
        let versions = tool_versions(&session.policy, &tools, &clone.repo, &preparation)?;
        prepare(&session.policy.prepare.setup, &clone.repo, &preparation)?;
        let origin = format!("https://github.com/{}", session.policy.repository);
        reseal(&clone.repo, &clone.sha, &origin, "")?;
        let after_setup = untracked(&clone.repo)?;
        let mut skipped = 0;
        let mut commands = 0;
        for (job, leg) in &legs {
            restore(&clone.repo, &after_setup)?;
            let environments = environment::for_leg(
                &clone.workflow,
                &clone.args,
                job,
                &leg.value,
                Some(&clone.scope),
                &clone.setup,
            )?;
            let deadline = limit.and_then(|limit| Instant::now().checked_add(limit));
            let mut earlier_ns = 0;
            let mut earlier = Vec::new();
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
                    earlier_ns,
                    deadline,
                };
                // A fresh folder no earlier command could write or plant links in.
                let dir = crate::sys::CheckScratch::new()?;
                match recording.record(&earlier, &dir.0, publish) {
                    Ok((proof, wall_ns)) => {
                        skipped += usize::from(proof.is_some());
                        earlier_ns += wall_ns;
                        earlier.extend(proof);
                    }
                    Err(error) => eprintln!("stoop: {}: {}", leg_ref(job, leg), run::safe(&error)),
                }
                reseal(&clone.repo, &clone.sha, &origin, &leg.directories[index])?;
            }
        }
        eprintln!("stoop: CI would skip {skipped} of {commands} recorded commands");
        Ok(skipped == commands && missing == 0)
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

type RecordArgs = (BTreeSet<String>, bool, bool, Option<Duration>);

/// The legs, `--all`, `--publish` and `--limit` of `stoop pass record`.
fn record_args(args: &[&str]) -> Option<RecordArgs> {
    let (mut legs, mut all, mut publish, mut limit) = (BTreeSet::new(), false, false, None);
    let mut args = args.iter();
    while let Some(&arg) = args.next() {
        match arg {
            "--all" => all = true,
            "--publish" => publish = true,
            "--limit" => {
                let seconds = run::parse_age(args.next()?).ok().filter(|&s| s > 0)?;
                limit = Some(Duration::from_secs(seconds));
            }
            _ if arg.starts_with("--") => return None,
            _ => {
                legs.insert(arg.to_owned());
            }
        }
    }
    (all || !legs.is_empty()).then_some((legs, all, publish, limit))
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
            let Some((legs, all, publish, limit)) = record_args(rest) else {
                eprintln!("{HELP}");
                return 2;
            };
            record(&legs, all, publish, limit)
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

    #[cfg(unix)]
    #[test]
    fn resealing_never_deletes_through_a_link() {
        use std::{fs, os::unix::fs::symlink};
        let dir = crate::sys::CheckScratch::new().unwrap();
        let (repo, other) = (dir.0.join("repo"), dir.0.join("other"));
        fs::create_dir_all(repo.join(".git/objects")).unwrap();
        fs::create_dir_all(other.join(".git")).unwrap();
        fs::write(other.join("alternates"), "kept\n").unwrap();
        symlink(&other, repo.join(".git/objects/info")).unwrap();
        assert!(super::reseal(&repo, "HEAD", "origin", "").is_err());
        symlink(&other, repo.join("sub")).unwrap();
        assert!(super::reseal(&repo, "HEAD", "origin", "sub").is_err());
        assert!(other.join("alternates").is_file() && other.join(".git").is_dir());
    }
}

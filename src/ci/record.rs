//! `stoop pass`: run a CI leg's commands in a clean clone of the current commit,
//! sign what they observed and publish it for the planner.
mod derive;
pub(super) mod native;

use super::{
    environment::{self, CommandEnvironment},
    model::{self, Entry, Leg},
    portable, runner,
    signed::{declared_value, leg_ref, now_ns, Admission},
};
use crate::{
    gha::workflow::Workflow,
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
    collections::{BTreeMap, BTreeSet, HashMap},
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus},
    time::{Duration, Instant},
};

const HELP: &str = "stoop pass record JOB/LEG... [--all] [--publish] [--limit 5m] [--workflow PATH]\nstoop pass status\nstoop pass keygen\n\n`record` runs the leg's commands in a clean clone of HEAD and prints whether CI would skip them.\n`--limit` stops a leg that runs longer, and publishes nothing for it.\nNothing needs setting up: your key is made on first use, and anyone who can push may publish a pass.\nA .stoop-passes.toml on the default branch only narrows or adds to that.";
/// How long a command has to stop after SIGTERM, which `stoop sh` passes on.
const STOP_GRACE: Duration = Duration::from_secs(10);
const REMOTE_BUDGET: Duration = Duration::from_secs(120);
/// In a command's recording folder: the native packages the overlay let it read.
const NATIVE_REPORT: &str = "native";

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
        let policy = Policy::load(
            remote.default_branch_file(signed::POLICY_PATH)?.as_deref(),
            &repository,
        )?;
        let key = crate::check::signing_key_or_new(&root)?;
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

    fn public_key(&self) -> String {
        signed::encode_key("ed25519", self.key.public_key().as_ref())
    }

    /// The leg patterns the default branch limits this key to; `None` when it
    /// lists no signers. An error when it lists others and not this one.
    fn patterns(&self) -> Result<Option<Vec<String>>, String> {
        let Some(listed) = self.policy.listed() else {
            return Ok(None);
        };
        listed
            .get(&self.key_id())
            .map(|(_, legs)| Some(legs.to_vec()))
            .ok_or_else(|| {
                format!(
                    "the default branch's {} does not trust your key; add it under [signers.NAME]: key = \"{}\"",
                    signed::POLICY_PATH,
                    self.public_key()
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
    fn new(session: &Session, named: Option<&str>) -> Result<Self, String> {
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

        let (workflow, mut args, setup_paths) =
            derive::workflow(&repo, named.or(session.policy.workflow.as_deref()))?;
        args.root = repo.clone();
        std::env::set_current_dir(&repo).map_err(|e| e.to_string())?;
        let preparation = scratch.0.join("prepare");
        match &session.policy.prepare.inventory {
            Some(commands) => prepare(commands, &repo, &preparation)?,
            None => derive::inventory(&workflow, &args, &repo, &preparation)?,
        }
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

/// A tool one command needs at CI's version.
struct Check {
    tool: String,
    /// Prints the version on this machine.
    argv: Vec<String>,
    expect: String,
    /// Compare the `x.y.z` in what it printed, not the text itself.
    exact: bool,
}

/// What one command needs from this machine.
#[derive(Default)]
struct Needs {
    checks: Vec<Check>,
    /// Programs the policy says the command starts, besides the checked tools.
    host: Vec<String>,
}

/// A command's needs and the versions found for them, or why it cannot run here.
type Checked = Result<(Needs, BTreeMap<String, String>), String>;

/// The tools the job installs before this command, checked as the policy's
/// portable entry states where one matches, else as read from the job.
fn needs(
    policy: &Policy,
    workflow: &Workflow,
    tree: &mut GitTree,
    job: &str,
    leg: &Leg,
    i: usize,
) -> Result<Needs, String> {
    let script = leg
        .scripts
        .get(i)
        .and_then(Option::as_ref)
        .ok_or("only `stoop sh` steps can be recorded")?;
    let vouched = policy
        .portable
        .get(&leg_ref(job, leg))
        .filter(|entry| entry.run == script.body);
    let installed = runner::installed(workflow, job, leg, i, tree)?;
    let (os, arch) = host();
    let cross = leg.platform != Some(format!("{os}/{arch}"));
    let mut needs = Needs::default();
    if let Some(entry) = vouched {
        for name in &entry.tools {
            let tool = policy.tools.get(name).ok_or("unknown tool")?;
            needs.checks.push(Check {
                tool: name.clone(),
                argv: tool.version.clone(),
                expect: tool.expect.clone(),
                exact: false,
            });
        }
        needs.host = entry.host_tools.clone();
    } else if let Some(reason) = installed.refusal(&script.body, cross) {
        return Err(reason);
    }
    for (name, version) in installed.tools {
        if needs.checks.iter().any(|check| check.tool == name) {
            continue;
        }
        let (_, argv) = portable::TOOLS
            .iter()
            .find(|(tool, _)| *tool == name)
            .ok_or_else(|| format!("stoop cannot check the version of {name}"))?;
        needs.checks.push(Check {
            tool: name,
            argv: argv.iter().map(|&word| word.to_owned()).collect(),
            expect: version,
            exact: true,
        });
    }
    Ok(needs)
}

/// The versions this machine prints, each equal to CI's. `printed` keeps each
/// version command's output, so it runs once.
fn versions(
    needs: &Needs,
    printed: &mut HashMap<Vec<String>, Option<String>>,
    repo: &Path,
    scratch: &Path,
) -> Result<BTreeMap<String, String>, String> {
    needs
        .checks
        .iter()
        .map(|check| {
            let text = printed
                .entry(check.argv.clone())
                .or_insert_with(|| {
                    let output = isolated(&check.argv, repo, scratch).ok()?.output().ok()?;
                    output
                        .status
                        .success()
                        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
                })
                .as_deref()
                .ok_or_else(|| {
                    format!("{} is not installed, CI uses {}", check.tool, check.expect)
                })?;
            let found = check
                .exact
                .then(|| portable::exact_version(text))
                .flatten()
                .unwrap_or_else(|| text.to_owned());
            if found != check.expect {
                return Err(format!(
                    "{} is {}, CI uses {}; put that version first on PATH",
                    check.tool,
                    run::safe(&found),
                    check.expect
                ));
            }
            Ok((check.tool.clone(), found))
        })
        .collect()
}

/// One command of a leg, run where nothing but the job's own declarations are set.
struct Recording<'a> {
    session: &'a Session,
    clone: &'a Clean,
    target: &'a derive::Target,
    job: &'a str,
    leg: &'a Leg,
    index: usize,
    environment: &'a CommandEnvironment,
    needs: &'a Needs,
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
        if self.portable() && !cfg!(target_os = "macos") {
            return Err("portable recording requires the macOS sandbox; nothing published".into());
        }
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
        if self.portable()
            && !fs::read_to_string(dir.join(NATIVE_REPORT))
                .is_ok_and(|report| report.lines().any(|line| line == "ran"))
        {
            return Err("the command was not started in the sandbox; nothing published".into());
        }
        let proof = Store::new(dir.join("store"))
            .load(&leg.commands[self.index])
            .into_iter()
            .next();
        Ok((passed, proof))
    }

    /// The list of programs the portable sandbox lets the command start.
    fn allowed(&self, dir: &Path) -> Result<PathBuf, String> {
        let mut list = String::new();
        let mut programs: Vec<PathBuf> = portable::HOST_PROGRAMS
            .iter()
            .filter_map(|program| which(program, &self.clone.repo))
            .collect();
        let tools = self
            .needs
            .checks
            .iter()
            .filter_map(|check| check.argv.first());
        for program in self.needs.host.iter().chain(tools) {
            programs.push(
                which(program, &self.clone.repo)
                    .ok_or_else(|| format!("{program} is not on PATH"))?,
            );
        }
        for path in &programs {
            list.push_str(path.to_str().ok_or("a tool path is not UTF-8")?);
            list.push('\n');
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
        for package in self.session.policy.native_packages() {
            list.push_str(&format!("native {package}\n"));
        }
        let report = dir.join(NATIVE_REPORT);
        let report = report.to_str().ok_or("a tool path is not UTF-8")?;
        list.push_str(&format!("report {report}\n"));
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
        let mut set_in_ci = self.target.runner_variables.clone();
        set_in_ci.insert("CI".to_owned());
        let salt = run::env_salt();
        let mut tree = GitTree::load(&self.clone.repo, "HEAD").map_err(|e| e.0)?;
        let proof = Admission {
            policy: &self.session.policy,
            recipient: &self.target.recipient,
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
    ) -> Result<(Option<Proof>, u64, bool), String> {
        let name = leg_ref(self.job, self.leg);
        let policy = &self.session.policy;
        let started_ns = now_ns();
        let (passed, proof) = self.run(dir)?;
        let bytes = match (&proof, passed) {
            (Some(proof), true) => proof.shared_bytes(&[], None),
            (None, true) => {
                eprintln!("stoop: {name}: passed, but nothing was recorded; nothing published");
                return Ok((None, 0, true));
            }
            (_, false) => Vec::new(),
        };
        let (os, arch) = host();
        // What the overlay let through, which only it can write. It creates the
        // file with the first package.
        let mut native: BTreeSet<String> = match fs::read_to_string(dir.join(NATIVE_REPORT)) {
            Ok(text) => text
                .lines()
                .filter(|line| *line != "ran")
                .map(str::to_owned)
                .collect(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => BTreeSet::new(),
            Err(error) => return Err(format!("cannot read the native package report: {error}")),
        };
        if passed && self.portable() && !native.is_empty() {
            native = native::verify(
                &self.clone.repo,
                &native,
                self.leg.platform.as_deref(),
                &self.clone.workflow.root,
                self.job,
                self.leg,
                self.index,
            )?;
        }

        let statement = Statement {
            schema: Statement::schema(),
            repository: policy.repository.clone(),
            workflow: self.clone.workflow.path.clone(),
            recipient: self.target.recipient.clone(),
            public_key: self.session.public_key(),
            signer: self.session.key_id(),
            leg: name.clone(),
            key: self.leg.commands[self.index].clone(),
            environment: self.environment.digest.clone(),
            os: os.into(),
            arch: arch.into(),
            guards: self.portable().then_some(portable::GUARDS),
            tools: self.versions.clone(),
            native: native.into_iter().collect(),
            proof_version: crate::trace::version::PROOF_VERSION,
            proof_blake3: blake3::hash(&bytes).to_hex().to_string(),
            commit: self.clone.sha.clone(),
            started_ns,
            finished_ns: now_ns(),
            passed,
        };
        let verdict = if passed {
            self.verdict(earlier, &statement, &bytes, dir)
        } else if self.portable() {
            Err("the command or sandbox failed; earlier passes are invalidated".into())
        } else {
            Err("the command failed".into())
        };
        match &verdict {
            Ok(_) if self.target.runner_variables.is_empty() => eprintln!(
                "stoop: {name}: accepted here, but CI may refuse it: the runners' variables are \
                 not known"
            ),
            Ok(_) => eprintln!("stoop: {name}: CI would skip this command"),
            Err(reason) => eprintln!("stoop: {name}: CI would run it: {}", run::safe(reason)),
        }
        // A failed or ambiguous launch invalidates this signer's earlier passes.
        // An invalidation only cancels this key's earlier passes, so without one it says
        // nothing anyone needs. A listing that fails must not lose a cancellation.
        let cancels = || {
            self.session
                .remote
                .recorded(&statement.signer, &statement.key)
                .unwrap_or(true)
        };
        if publish && (verdict.is_ok() || !passed && cancels()) {
            let (reference, record) = signed::sign(&statement, &bytes, &self.session.key)?;
            let sealed = signed::seal(
                &signed::recipient_key(&self.target.recipient)?,
                &policy.repository,
                &reference,
                record,
            )?;
            self.session.remote.publish(&reference, &sealed)?;
            eprintln!("stoop: {name}: published {reference}");
        }
        Ok((verdict.ok(), statement.wall_ns(), passed))
    }
}

fn record(args: &RecordArgs) -> Result<bool, String> {
    let RecordArgs {
        legs: wanted,
        all,
        publish,
        limit,
        workflow,
    } = args;
    let session = Session::open()?;
    // Refuse a key the default branch does not list before doing any work.
    session.patterns()?;
    let target = derive::target(&session.policy)?;
    let original = std::env::current_dir().map_err(|e| e.to_string())?;
    let clone = Clean::new(&session, workflow.as_deref())?;
    let result = (|| {
        let id = session.key_id();
        let legs: Vec<(&str, &Leg)> = clone
            .legs()
            .filter(|(job, leg)| {
                let name = leg_ref(job, leg);
                wanted.contains(&name)
                    || *all
                        && !leg.commands.is_empty()
                        && leg.scripts.iter().all(Option::is_some)
                        && session.policy.trusts(&id, &name)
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
        let preparation = clone.scratch.0.join("prepare");
        // The jobs are read before any code of the branch runs against the clone.
        let mut tree = GitTree::load(&clone.repo, "HEAD").map_err(|e| e.0)?;
        let wanted_tools: Vec<Vec<Result<Needs, String>>> = legs
            .iter()
            .map(|(job, leg)| {
                (0..leg.commands.len())
                    .map(|i| needs(&session.policy, &clone.workflow, &mut tree, job, leg, i))
                    .collect()
            })
            .collect();
        let mut printed = HashMap::new();
        let checked: Vec<Vec<Checked>> = wanted_tools
            .into_iter()
            .map(|leg| {
                leg.into_iter()
                    .map(|command| {
                        let needs = command?;
                        let found = versions(&needs, &mut printed, &clone.repo, &preparation)?;
                        Ok((needs, found))
                    })
                    .collect()
            })
            .collect();
        if checked.iter().flatten().any(Result::is_ok) {
            match &session.policy.prepare.setup {
                Some(commands) => prepare(commands, &clone.repo, &preparation)?,
                None => {
                    let installs = derive::installs(&clone.workflow, &clone.repo, &legs);
                    prepare(&installs, &clone.repo, &preparation)?;
                }
            }
        }
        let origin = format!("https://github.com/{}", session.policy.repository);
        reseal(&clone.repo, &clone.sha, &origin, "")?;
        let after_setup = untracked(&clone.repo)?;
        let mut skipped = 0;
        let commands: usize = legs.iter().map(|(_, leg)| leg.commands.len()).sum();
        for ((job, leg), checked) in legs.iter().zip(&checked) {
            restore(&clone.repo, &after_setup)?;
            // One leg whose job cannot be rendered must not stop the others.
            let environments = match environment::for_leg(
                &clone.workflow,
                &clone.args,
                job,
                &leg.value,
                Some(&clone.scope),
                &clone.setup,
            ) {
                Ok(environments) => environments,
                Err(error) => {
                    eprintln!("stoop: {}: {}", leg_ref(job, leg), run::safe(&error));
                    continue;
                }
            };
            let deadline = limit.and_then(|limit| Instant::now().checked_add(limit));
            let mut earlier_ns = 0;
            let mut earlier = Vec::new();
            for (index, command) in checked.iter().enumerate() {
                let ((needs, versions), environment) = match command {
                    Ok(command) => match environments.get(&leg.commands[index]) {
                        Some(environment) => (command, environment),
                        None => {
                            eprintln!("stoop: {}: no job environment", leg_ref(job, leg));
                            break;
                        }
                    },
                    // Nothing later in the leg could be accepted without this one.
                    Err(error) => {
                        eprintln!("stoop: {}: {}", leg_ref(job, leg), run::safe(error));
                        break;
                    }
                };
                let recording = Recording {
                    session: &session,
                    clone: &clone,
                    target: &target,
                    job,
                    leg,
                    index,
                    environment,
                    needs,
                    versions,
                    earlier_ns,
                    deadline,
                };
                // A fresh folder no earlier command could write or plant links in.
                let dir = crate::sys::CheckScratch::new()?;
                let passed = match recording.record(&earlier, &dir.0, *publish) {
                    Ok((proof, wall_ns, passed)) => {
                        skipped += usize::from(proof.is_some());
                        earlier_ns += wall_ns;
                        earlier.extend(proof);
                        passed
                    }
                    Err(error) => {
                        eprintln!("stoop: {}: {}", leg_ref(job, leg), run::safe(&error));
                        false
                    }
                };
                reseal(&clone.repo, &clone.sha, &origin, &leg.directories[index])?;
                if !passed {
                    break;
                }
            }
        }
        eprintln!("stoop: CI would skip {skipped} of {commands} recorded commands");
        Ok(skipped == commands && missing == 0)
    })();
    // The clone is removed from outside it.
    let _ = std::env::set_current_dir(original);
    if *publish {
        let week_ago = now_ns() / 1_000_000_000 - 7 * 86_400;
        if let Err(error) = session.remote.prune(&session.key_id(), week_ago) {
            eprintln!("stoop: old records kept: {}", run::safe(&error));
        }
    }
    result
}

fn status() -> Result<bool, String> {
    let session = Session::open()?;
    println!("key: {}", session.public_key());
    println!(
        "trusted for: {}",
        session.patterns()?.map_or_else(
            || "every leg (the default branch lists no signers)".into(),
            |legs| legs.join(" ")
        )
    );
    println!(
        "published records: {}",
        session.remote.count(&session.key_id())?
    );
    Ok(true)
}

/// What `stoop pass record` was asked to do.
#[derive(Default)]
struct RecordArgs {
    legs: BTreeSet<String>,
    all: bool,
    publish: bool,
    limit: Option<Duration>,
    workflow: Option<String>,
}

fn record_args(args: &[&str]) -> Option<RecordArgs> {
    let mut wanted = RecordArgs::default();
    let mut args = args.iter();
    while let Some(&arg) = args.next() {
        match arg {
            "--all" => wanted.all = true,
            "--publish" => wanted.publish = true,
            "--limit" => {
                let seconds = run::parse_age(args.next()?).ok().filter(|&s| s > 0)?;
                wanted.limit = Some(Duration::from_secs(seconds));
            }
            "--workflow" => wanted.workflow = Some((*args.next()?).to_owned()),
            _ if arg.starts_with("--") => return None,
            _ => {
                wanted.legs.insert(arg.to_owned());
            }
        }
    }
    (wanted.all || !wanted.legs.is_empty()).then_some(wanted)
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
            let Some(wanted) = record_args(rest) else {
                eprintln!("{HELP}");
                return 2;
            };
            record(&wanted)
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

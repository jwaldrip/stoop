//! A signed check is an explicit, standalone CI job. Ordinary command proofs
//! and workflow receipts never confer trust on a developer's machine.
mod engine;
mod evidence;
mod outputs;
mod policy;

use crate::{run, sync::Remote};
use policy::{Check, Spec};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    env,
    ffi::OsString,
    fs::OpenOptions,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const MAX_LOG: usize = 1024 * 1024;
const MAX_OUTPUTS: usize = 60 * 1024 * 1024;
const USAGE: &str = "stoop check keygen
stoop check run NAME [--publish | --trust BRANCH] [--remote NAME] [--into NEW_DIR] [--engine container|docker]
stoop check plan NAME --trust BRANCH [--remote NAME] [--into NEW_DIR] [--format text|json|github]

Run checks declared in the committed .stoop-checks.toml. Only the named remote
branch can authorize a skip. Protect that branch and the CI invocation. Use
--into to receive declared outputs in a new directory. A plan never runs code.";

struct Capture {
    status: i32,
    log: Option<Vec<u8>>,
    outputs: Vec<u8>,
}

struct Options<'a> {
    name: &'a str,
    plan: bool,
    publish: bool,
    trust: Option<&'a str>,
    remote: &'a str,
    engine: &'a str,
    into: Option<&'a Path>,
    format: &'a str,
}

impl<'a> Options<'a> {
    fn parse(args: &'a [&'a str]) -> Result<Self, String> {
        let [verb, name, rest @ ..] = args else {
            return Err(USAGE.into());
        };
        if !matches!(*verb, "plan" | "run") || !policy::valid_name(name) {
            return Err(USAGE.into());
        }
        let mut o = Options {
            name,
            plan: *verb == "plan",
            publish: false,
            trust: None,
            remote: "origin",
            engine: if cfg!(target_os = "macos") {
                "container"
            } else {
                "docker"
            },
            into: None,
            format: "text",
        };
        let mut seen = std::collections::BTreeSet::new();
        let mut tail = rest.iter().copied();
        while let Some(flag) = tail.next() {
            if !seen.insert(flag) {
                return Err(format!("duplicate option {flag}"));
            }
            if flag == "--publish" && !o.plan {
                o.publish = true;
                continue;
            }
            let value = tail
                .next()
                .filter(|s| !s.is_empty() && !s.starts_with('-'))
                .ok_or_else(|| format!("expected a value after {flag}"))?;
            match flag {
                "--trust" => o.trust = Some(value),
                "--remote"
                    if value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                        && !value.starts_with('.') =>
                {
                    o.remote = value
                }
                "--into" => o.into = Some(Path::new(value)),
                "--engine" if !o.plan && matches!(value, "container" | "docker") => {
                    o.engine = value
                }
                "--format" if o.plan && matches!(value, "json" | "text" | "github") => {
                    o.format = value
                }
                _ => return Err(format!("invalid option or value for {flag}")),
            }
        }
        if o.plan && o.trust.is_none() {
            return Err("plan requires --trust BRANCH".into());
        }
        if o.publish && o.trust.is_some() {
            return Err("--publish requires a fresh run, not --trust".into());
        }
        Ok(o)
    }
}

fn git(root: &Path) -> Command {
    let mut git = Command::new("git");
    git.current_dir(root)
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    for (key, _) in env::vars_os() {
        if key.as_encoded_bytes().starts_with(b"GIT_") {
            git.env_remove(key);
        }
    }
    git.env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_TERMINAL_PROMPT", "0");
    git
}

fn local(root: &Path, args: &[&str]) -> Result<String, String> {
    let result = git(root).args(args).output().map_err(|e| e.to_string())?;
    if !result.status.success() {
        return Err(format!("cannot read repository with git {}", args[0]));
    }
    String::from_utf8(result.stdout)
        .map(|s| s.trim_end().to_owned())
        .map_err(|_| "invalid git response".into())
}

struct Candidate {
    root: PathBuf,
    commit: String,
    tree: String,
}

impl Candidate {
    fn load(root: PathBuf) -> Result<Self, String> {
        let commit = local(&root, &["rev-parse", "--verify", "HEAD^{commit}"])?;
        let tree = local(
            &root,
            &["rev-parse", "--verify", &format!("{commit}^{{tree}}")],
        )?;
        let candidate = Self { root, commit, tree };
        candidate.ensure_current()?;
        Ok(candidate)
    }

    fn ensure_current(&self) -> Result<(), String> {
        // A normal diff can silently ignore assume-unchanged or sparse files.
        // ls-files -v marks them lowercase or S instead of H. Stream records
        // so a large checkout does not become a second copy of the tree.
        use std::io::BufRead;
        let mut child = git(&self.root)
            .args(["ls-files", "-v", "-z"])
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        let mut entries = io::BufReader::new(child.stdout.take().unwrap());
        let mut entry = Vec::new();
        let result = loop {
            entry.clear();
            match entries.read_until(0, &mut entry) {
                Ok(0) => break Ok(()),
                Ok(_) if entry.starts_with(b"H ") && entry.ends_with(&[0]) => {}
                _ => break Err("cannot check hidden or unmerged tracked files; use a full index"),
            }
        };
        drop(entries);
        let status = child.wait().map_err(|e| e.to_string())?;
        result?;
        if !status.success() {
            return Err("cannot read Git index flags".into());
        }
        for args in [
            &[
                "diff",
                "--cached",
                "--quiet",
                "--no-ext-diff",
                "--no-textconv",
                self.commit.as_str(),
                "--",
            ][..],
            &["diff", "--quiet", "--no-ext-diff", "--no-textconv", "--"],
        ] {
            if !git(&self.root)
                .args(args)
                .status()
                .map_err(|e| e.to_string())?
                .success()
            {
                return Err("tracked files differ from HEAD or cannot be checked; commit staged and unstaged changes first".into());
            }
        }
        if local(&self.root, &["rev-parse", "--verify", "HEAD"])? != self.commit {
            return Err("HEAD changed during the check".into());
        }
        Ok(())
    }

    fn definition(&self, name: &str) -> Result<Check, String> {
        let entry = local(
            &self.root,
            &["ls-tree", &self.tree, "--", ".stoop-checks.toml"],
        )?;
        if !entry.starts_with("100644 blob ") && !entry.starts_with("100755 blob ") {
            return Err("commit .stoop-checks.toml as a regular file".into());
        }
        let mut child = git(&self.root)
            .args([
                "cat-file",
                "blob",
                &format!("{}:.stoop-checks.toml", self.tree),
            ])
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        let mut bytes = Vec::new();
        let read = child
            .stdout
            .take()
            .unwrap()
            .take(policy::MAX_POLICY as u64 + 1)
            .read_to_end(&mut bytes);
        let status = child.wait().map_err(|e| e.to_string())?;
        if read.is_err() || !status.success() {
            return Err("cannot read bounded check policy from HEAD".into());
        }
        Check::parse(&bytes, name)
    }
}

// The log is guest-controlled. Suspend runner command processing across the
// entire stream, including commands split between separate reads.
fn guarded<T>(planning: bool, work: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    if !run::env_switch("GITHUB_ACTIONS", true) {
        return work();
    }
    let mut nonce = [0u8; 24];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "cannot protect the Actions log")?;
    let token = crate::pass::encode_chunk(&nonce);
    let marker = |s: String| {
        if planning {
            eprintln!("{s}")
        } else {
            println!("{s}")
        }
    };
    marker(format!("::stop-commands::{token}"));
    let outcome = work();
    marker(format!("\n::{token}::"));
    outcome
}

fn display_log(bytes: &[u8]) -> Result<(), String> {
    io::stdout()
        .lock()
        .write_all(bytes)
        .map_err(|e| e.to_string())
}

fn accept(
    candidate: &Candidate,
    check: &Check,
    remote: &Remote,
    o: &Options<'_>,
) -> Result<String, String> {
    for flag in ["STOOP_FULL", "STOOP_OFF", "STOOP_SHADOW"] {
        if run::env_switch(flag, true) {
            return Err(format!("{flag} is set"));
        }
    }
    if matches!(
        env::var("GITHUB_EVENT_NAME").as_deref(),
        Ok("schedule" | "pull_request_target")
    ) {
        return Err("this event requires a fresh run".into());
    }
    if (o.format == "github" || run::env_switch("GITHUB_ACTIONS", true))
        && env::var("GITHUB_SHA").as_deref() != Ok(candidate.commit.as_str())
    {
        return Err("HEAD differs from GITHUB_SHA".into());
    }
    if candidate.definition(o.name)?.identity() != check.identity() {
        return Err("check differs from the protected branch".into());
    }
    let roots = &check.spec.outputs;
    if !roots.is_empty() && o.into.is_none() {
        return Err("declared outputs require --into NEW_DIR".into());
    }
    let replay = evidence::lookup(remote, check, &candidate.tree)?;
    candidate.ensure_current()?;
    evidence::fresh(replay.finished, check.max_age, evidence::clock()?)?;
    if let Some(into) = o.into {
        outputs::restore(&replay.outputs, roots, into)?;
    } else if !replay.outputs.is_empty() {
        return Err("undeclared outputs".into());
    }
    guarded(o.plan, || {
        if o.plan {
            io::stderr()
                .lock()
                .write_all(&replay.log)
                .map_err(|e| e.to_string())
        } else {
            display_log(&replay.log)
        }
    })?;
    Ok(replay.signer)
}

fn run_check(
    candidate: &Candidate,
    check: &Check,
    remote: &Remote,
    o: &Options<'_>,
) -> Result<i32, String> {
    let spec = &check.spec;
    if o.trust.is_some() {
        match accept(candidate, check, remote, o) {
            Ok(signer) => {
                eprintln!(
                    "stoop: reused {} from {signer}; replayed the log",
                    check.name
                );
                return Ok(0);
            }
            Err(e) => eprintln!("stoop: running {}: {}", check.name, run::safe(&e)),
        }
    }
    let platform = match env::consts::ARCH {
        "aarch64" => "linux/arm64",
        "x86_64" => "linux/amd64",
        _ => return Err("unsupported check architecture".into()),
    };
    if spec.platform != platform {
        return Err(format!(
            "{} requires a native {} host",
            check.name, spec.platform
        ));
    }
    if !spec.outputs.is_empty() && o.into.is_none() && !o.publish {
        return Err("declare --into NEW_DIR to receive outputs".into());
    }
    let key = if o.publish {
        if run::env_switch("STOOP_OFF", true) || run::env_switch("STOOP_NO_RECORD", true) {
            return Err("recording is disabled".into());
        }
        Some(evidence::signing_key(&candidate.root)?)
    } else {
        None
    };
    candidate.ensure_current()?;
    let started = evidence::clock()?;
    let mut capture = match guarded(false, || {
        engine::execute(&candidate.root, &candidate.tree, spec, o.engine)
    }) {
        Ok(result) => result,
        Err(e) => {
            eprintln!("stoop: check did not complete: {}", run::safe(&e));
            Capture {
                status: 125,
                log: None,
                outputs: Vec::new(),
            }
        }
    };
    if capture.status == 0 {
        match outputs::canonical(&capture.outputs, &spec.outputs) {
            Ok(bytes) => capture.outputs = bytes,
            Err(e) => {
                eprintln!("stoop: invalid check outputs: {}", run::safe(&e));
                capture.status = 1;
            }
        }
    }
    if let Some(key) = key {
        if let Err(e) = evidence::publish(
            remote,
            &key,
            check,
            &candidate.tree,
            o.engine,
            started,
            &capture,
        ) {
            eprintln!("stoop: could not publish this result: {}", run::safe(&e));
        }
    }
    if capture.status == 0 {
        if let Some(into) = o.into {
            outputs::restore(&capture.outputs, &spec.outputs, into)?;
        }
    }
    Ok(capture.status)
}

fn report(o: &Options<'_>, decision: Result<String, String>) -> Result<i32, String> {
    let skip = decision.is_ok();
    let reason = match decision {
        Ok(signer) => format!("verified signer {signer}"),
        Err(e) => run::safe(&e),
    };
    match o.format {
        "json" => println!(
            "{}",
            serde_json::json!({"check": o.name, "skip": skip, "reason": reason})
        ),
        "github" => {
            let path = env::var_os("GITHUB_OUTPUT").ok_or("missing GITHUB_OUTPUT")?;
            let mut out = OpenOptions::new()
                .append(true)
                .open(path)
                .map_err(|e| e.to_string())?;
            writeln!(out, "check={}\nskip={skip}", o.name).map_err(|e| e.to_string())?;
            eprintln!("stoop: {}: skip={skip}: {reason}", o.name);
        }
        _ => println!("{}: skip={skip}: {reason}", o.name),
    }
    Ok(0)
}

fn execute(args: &[OsString]) -> Result<i32, String> {
    let args: Vec<_> = args
        .iter()
        .map(|s| s.to_str().ok_or("expected UTF-8 arguments"))
        .collect::<Result<_, _>>()?;
    if matches!(args.as_slice(), [] | ["--help" | "-h" | "help"]) {
        println!("{USAGE}");
        return Ok(0);
    }
    let root = run::find_root(&env::current_dir().map_err(|e| e.to_string())?);
    if args == ["keygen"] {
        evidence::keygen(&root)?;
        return Ok(0);
    }
    let o = Options::parse(&args)?;
    let remote = Remote::from_spec(&format!("git:{}", o.remote), &root, o.publish)?;
    let load = || {
        let candidate = Candidate::load(root)?;
        let check = match o.trust {
            Some(branch) => Check::parse(&remote.trusted_check_policy(branch)?, o.name)?,
            None => candidate.definition(o.name)?,
        };
        if o.into.is_some() && check.spec.outputs.is_empty() {
            return Err("check declares no outputs".to_string());
        }
        Ok((candidate, check))
    };
    if o.plan {
        return report(
            &o,
            load().and_then(|(candidate, check)| accept(&candidate, &check, &remote, &o)),
        );
    }
    let (candidate, check) = load()?;
    run_check(&candidate, &check, &remote, &o)
}

pub(crate) fn command(args: &[OsString]) -> i32 {
    match execute(args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("stoop: {}", run::safe(&e));
            2
        }
    }
}

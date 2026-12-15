use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::ci::{edit, model};
use crate::gha::workflow::parse;
use serde::Serialize;

#[derive(Default)]
struct Options {
    workflows: Vec<String>,
    plan_job: Option<String>,
    runner: Option<String>,
    action_ref: Option<String>,
    repository: Option<String>,
    identity_env: Vec<String>,
    matrices: std::collections::BTreeMap<String, serde_json::Value>,
    write: bool,
    check: bool,
    json: bool,
}

fn valid_ref(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn options(args: &[OsString]) -> Result<Options, String> {
    let mut o = Options::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let s = arg.to_str().ok_or("arguments must be UTF-8")?;
        let mut value = || -> Result<String, String> {
            iter.next()
                .and_then(|v| v.to_str())
                .map(str::to_owned)
                .ok_or_else(|| format!("{s} requires a value"))
        };
        match s {
            "--workflow" => o.workflows.push(value()?),
            "--matrix" => model::add_matrix(&mut o.matrices, &value()?)?,
            "--plan-job" => o.plan_job = Some(value()?),
            "--plan-runner" => o.runner = Some(value()?),
            "--action-ref" => o.action_ref = Some(value()?),
            "--repository" => o.repository = Some(value()?),
            "--identity-env" => {
                let name = value()?;
                if name.is_empty()
                    || !name.bytes().enumerate().all(|(i, b)| {
                        b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit())
                    })
                {
                    return Err("--identity-env requires an environment variable name".into());
                }
                if !o.identity_env.contains(&name) {
                    o.identity_env.push(name);
                }
            }
            "--write" => o.write = true,
            "--check" => o.check = true,
            "--format" => match value()?.as_str() {
                "json" => o.json = true,
                "text" => o.json = false,
                _ => return Err("--format must be text or json".into()),
            },
            _ => return Err(format!("unknown ci setup argument: {s}")),
        }
    }
    if o.write && o.check {
        return Err("--write and --check cannot be combined".into());
    }
    if o.action_ref.as_deref().is_some_and(|s| !valid_ref(s)) {
        return Err("--action-ref must be a full lowercase commit SHA".into());
    }
    o.identity_env.sort();
    Ok(o)
}

fn resolve_pin() -> Result<String, String> {
    let tag = format!(
        "repos/jwaldrip/stoop/git/ref/tags/v{}",
        env!("CARGO_PKG_VERSION")
    );
    let result = Command::new("gh")
        .args(["api", &tag])
        .output()
        .map_err(|_| {
            "could not run gh to resolve the installed Stoop release; provide --action-ref"
        })?;
    if !result.status.success() {
        return Err("could not resolve installed Stoop release; provide --action-ref".into());
    }
    let json: serde_json::Value =
        serde_json::from_slice(&result.stdout).map_err(|_| "invalid GitHub tag response")?;
    if json.pointer("/object/type").and_then(|v| v.as_str()) != Some("commit") {
        return Err("release tag is not a lightweight commit tag; provide --action-ref".into());
    }
    let sha = json
        .pointer("/object/sha")
        .and_then(|v| v.as_str())
        .filter(|s| valid_ref(s))
        .ok_or("release tag did not resolve to a full commit SHA")?;
    Ok(sha.to_owned())
}

fn workflow_paths(root: &Path, explicit: &[String]) -> Result<Vec<PathBuf>, String> {
    let dir = root.join(".github/workflows");
    for p in [root.join(".github"), dir.clone()] {
        let m = fs::symlink_metadata(&p)
            .map_err(|e| format!("cannot inspect workflow directory: {e}"))?;
        if m.file_type().is_symlink() || !m.is_dir() {
            return Err("workflow directory must be a real directory".into());
        }
    }
    let mut paths = if explicit.is_empty() {
        fs::read_dir(&dir)
            .map_err(|e| format!("cannot read workflow directory: {e}"))?
            .map(|e| e.map(|e| e.path()).map_err(|e| e.to_string()))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter(|p| matches!(p.extension().and_then(|x| x.to_str()), Some("yml" | "yaml")))
            .collect()
    } else {
        let mut out = Vec::new();
        for p in explicit {
            let path = Path::new(p);
            if path.is_absolute()
                || path
                    .components()
                    .any(|c| !matches!(c, Component::Normal(_)))
                || path.parent() != Some(Path::new(".github/workflows"))
                || !matches!(
                    path.extension().and_then(|s| s.to_str()),
                    Some("yml" | "yaml")
                )
            {
                return Err(format!(
                    "workflow must be a direct .github/workflows/*.yml or *.yaml path: {p}"
                ));
            }
            out.push(root.join(path));
        }
        out
    };
    paths.sort();
    if paths.windows(2).any(|p| p[0] == p[1]) {
        return Err("duplicate workflow path".into());
    }
    for p in &paths {
        let m = fs::symlink_metadata(p).map_err(|e| format!("cannot inspect workflow: {e}"))?;
        if !m.file_type().is_file() || m.file_type().is_symlink() {
            return Err(format!("workflow is not a regular file: {}", p.display()));
        }
    }
    Ok(paths)
}

#[derive(Serialize)]
struct Report {
    workflow: String,
    repository: Option<String>,
    jobs: Vec<model::Entry>,
    changed: bool,
    diff: String,
}

struct Pending {
    path: PathBuf,
    before: String,
    after: String,
    report: Report,
}

fn diff(before: &str, after: &str, path: &str) -> String {
    if before == after {
        return String::new();
    }
    let old: Vec<&str> = before.lines().collect();
    let new: Vec<&str> = after.lines().collect();
    let prefix = old.iter().zip(&new).take_while(|(a, b)| a == b).count();
    let suffix = old[prefix..]
        .iter()
        .rev()
        .zip(new[prefix..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let context_before = prefix.min(3);
    let context_after = suffix.min(3);
    let start = prefix - context_before;
    let old_end = old.len() - suffix;
    let new_end = new.len() - suffix;
    let mut out = format!(
        "--- a/{path}\n+++ b/{path}\n@@ -{},{} +{},{} @@\n",
        start + 1,
        old_end - start + context_after,
        start + 1,
        new_end - start + context_after
    );
    for line in &old[start..prefix] {
        out.push(' ');
        out.push_str(line);
        out.push('\n');
    }
    for line in &old[prefix..old_end] {
        out.push('-');
        out.push_str(line);
        out.push('\n');
    }
    for line in &new[prefix..new_end] {
        out.push('+');
        out.push_str(line);
        out.push('\n');
    }
    for line in &old[old_end..old_end + context_after] {
        out.push(' ');
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn atomic_write(path: &Path, before: &str, after: &str) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.file_type().is_file() || fs::read_to_string(path).map_err(|e| e.to_string())? != before
    {
        return Err(format!("{} changed during setup", path.display()));
    }
    let dir = path.parent().ok_or("invalid workflow path")?;
    let mut last_error = String::new();
    for n in 0..100 {
        let temp = dir.join(format!(".stoop-setup-{}-{n}.tmp", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).open(&temp) {
            Ok(mut file) => {
                let result = (|| -> Result<(), String> {
                    file.set_permissions(meta.permissions())
                        .map_err(|e| e.to_string())?;
                    file.write_all(after.as_bytes())
                        .map_err(|e| e.to_string())?;
                    file.sync_all().map_err(|e| e.to_string())?;
                    if fs::read_to_string(path).map_err(|e| e.to_string())? != before {
                        return Err("workflow changed during setup".into());
                    }
                    fs::rename(&temp, path).map_err(|e| e.to_string())
                })();
                if result.is_err() {
                    let _ = fs::remove_file(&temp);
                }
                return result;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last_error = e.to_string(),
            Err(e) => return Err(e.to_string()),
        }
    }
    Err(format!("cannot create temporary workflow: {last_error}"))
}

// actions/checkout uses the GitHub HTTPS URL without the .git suffix,
// even when the local developer uses SSH. Never copy a raw remote into a report.
fn github_repository(root: &Path, supplied: Option<String>) -> Result<Option<String>, String> {
    fn valid(s: &str) -> bool {
        s.split('/').count() == 2
            && s.split('/').all(|part| {
                !part.is_empty()
                    && part != "."
                    && part != ".."
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            })
    }
    if let Some(repo) = supplied {
        if !valid(&repo) {
            return Err("expected --repository OWNER/REPO".into());
        }
        return Ok(Some(repo));
    }
    let Some(origin) = crate::run::origin(root) else {
        return Ok(None);
    };
    let repo = [
        "https://github.com/",
        "git@github.com:",
        "ssh://git@github.com/",
    ]
    .iter()
    .find_map(|start| origin.strip_prefix(start))
    .map(|s| s.strip_suffix(".git").unwrap_or(s));
    Ok(repo.filter(|s| valid(s)).map(str::to_owned))
}

fn run(args: &[OsString]) -> Result<i32, String> {
    let opts = options(args)?;
    let root = std::env::current_dir().map_err(|e| e.to_string())?;
    let paths = workflow_paths(&root, &opts.workflows)?;
    let repository = github_repository(&root, opts.repository)?;
    let scope = repository.as_ref().map(|name| {
        crate::run::scope_for_origin(&root, Some(&format!("https://github.com/{name}")))
    });
    let plan = opts.plan_job.as_deref().unwrap_or("stoop-plan");
    let runner = opts.runner.as_deref().unwrap_or("ubuntu-latest");
    let mut resolved = opts.action_ref.clone();
    let mut pending = Vec::new();
    for path in paths {
        let rel = path
            .strip_prefix(&root)
            .map_err(|_| "workflow path escapes repository")?
            .to_str()
            .ok_or("workflow path is not UTF-8")?
            .to_owned();
        let before = fs::read_to_string(&path).map_err(|e| format!("{rel}: {e}"))?;
        edit::validate_yaml(&before).map_err(|e| format!("{rel}: {e}"))?;
        let workflow = parse(&rel, &before).map_err(|e| format!("{rel}: {e}"))?;
        let entries = model::inventory_with(
            &workflow,
            plan,
            &opts.identity_env,
            &opts.matrices,
            scope.as_deref(),
        )
        .map_err(|e| format!("{rel}: {e}"))?;
        let needs_edit = entries.iter().any(|e| e.reason.is_none())
            || edit::existing_pin(&workflow.root).is_some();
        let (after, rendered_entries) = if needs_edit {
            let existing = workflow
                .root
                .get("jobs")
                .and_then(|jobs| jobs.get(plan))
                .and_then(|job| edit::existing_pin(&serde_json::json!({"jobs": {"planner": job}})))
                .or_else(|| edit::existing_pin(&workflow.root));
            let pin = if let Some(pin) = &resolved {
                pin.clone()
            } else if let Some(pin) = existing {
                pin
            } else {
                let pin = resolve_pin()?;
                resolved = Some(pin.clone());
                pin
            };
            let result = edit::render(
                &rel,
                &before,
                &entries,
                plan,
                runner,
                &pin,
                &opts.identity_env,
            )
            .map_err(|e| format!("{rel}: {e}"))?;
            let parsed = parse(&rel, &result).map_err(|e| format!("{rel}: {e}"))?;
            let after_entries = model::inventory_with(
                &parsed,
                plan,
                &opts.identity_env,
                &opts.matrices,
                scope.as_deref(),
            )
            .map_err(|e| format!("{rel}: edited workflow is invalid: {e}"))?;
            for original in entries.iter().filter(|entry| entry.reason.is_none()) {
                match after_entries.iter().find(|entry| entry.id == original.id) {
                    Some(entry) if entry.reason.is_none() && entry.gated => {}
                    Some(entry) => {
                        return Err(format!(
                            "{rel}: {} is not safely gated after editing: {}",
                            original.id,
                            entry.reason.as_deref().unwrap_or("gate missing")
                        ))
                    }
                    None => {
                        return Err(format!("{rel}: {} disappeared after editing", original.id))
                    }
                }
            }
            let again = edit::render(
                &rel,
                &result,
                &after_entries,
                plan,
                runner,
                &pin,
                &opts.identity_env,
            )
            .map_err(|e| format!("{rel}: edited workflow is not idempotent: {e}"))?;
            if result != again {
                return Err(format!("{rel}: editor is not byte-idempotent"));
            }
            (result, after_entries)
        } else {
            (before.clone(), entries)
        };
        let report = Report {
            workflow: rel.clone(),
            repository: repository.clone(),
            jobs: rendered_entries,
            changed: before != after,
            diff: diff(&before, &after, &rel),
        };
        pending.push(Pending {
            path,
            before,
            after,
            report,
        });
    }
    let changed = pending.iter().any(|p| p.report.changed);
    if opts.write {
        for p in &pending {
            if p.report.changed {
                atomic_write(&p.path, &p.before, &p.after)?;
            }
        }
    }
    if opts.json {
        let reports: Vec<&Report> = pending.iter().map(|p| &p.report).collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&reports).map_err(|e| e.to_string())?
        );
    } else {
        for p in &pending {
            println!(
                "{}: {}",
                p.report.workflow,
                if p.report.changed {
                    if opts.write {
                        "updated"
                    } else {
                        "changes available"
                    }
                } else {
                    "unchanged"
                }
            );
            if let Some(repo) = &p.report.repository {
                println!("  Actions checkout: {repo}");
            } else {
                println!("  Base keys only. Use --repository OWNER/REPO for Actions lookup keys.");
            }
            for job in &p.report.jobs {
                if let Some(reason) = &job.reason {
                    println!("  {}: unsupported: {}", job.id, reason);
                }
                for leg in &job.legs {
                    println!("  {}: {} ({})", job.id, leg.name, leg.key);
                    if let Some(reason) = &leg.unresolved {
                        println!("    unresolved: {reason}");
                    }
                    for command in &leg.commands {
                        println!("    command: {command}");
                    }
                }
            }
            if !opts.write {
                print!("{}", p.report.diff);
            }
        }
    }
    Ok(if opts.check && changed { 1 } else { 0 })
}

pub(crate) fn cmd(args: &[OsString]) -> i32 {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("stoop ci setup [--workflow PATH]... [--write|--check] [--format text|json] [--repository OWNER/REPO] [--matrix JOB=FILE]... [--identity-env NAME]... [--plan-job ID] [--plan-runner LABEL] [--action-ref SHA]\nPreview changes and stable command keys by default. --check exits 1 for drift. Review the diff before committing; job planning is experimental.");
        return 0;
    }
    match run(args) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("stoop ci setup: {error}");
            2
        }
    }
}

//! Read-only GitHub Actions history. A truncated or inconsistent listing is an error, never an
//! empty history. Examine at most five pages in creation order. The eight ordinary sources
//! and any idle runs or targeted merge lookup share a ceiling of sixteen runs, 500 jobs each.
//! Older runs end the search only after that order has been checked. API bodies and diagnostic
//! output are never displayed.

use crate::gh::jobs_per_page;
use serde_json::Value;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub(crate) struct PastJob {
    pub run_id: u64,
    pub attempt: u64,
    pub job_id: u64,
    pub sha: String,
    pub pr_head: Option<String>,
    pub name: String,
    pub url: String,
    // Scheduling hint only. Never evidence of success or of time saved.
    pub elapsed: Option<u64>,
    pub success: bool,
    pub inert: bool,
    pub steps: Vec<String>,
}

const MAX_BODY: usize = 4 * 1024 * 1024;
const RUNS_PER_PAGE: usize = 100;
const MAX_RUN_PAGES: usize = 5;
const MAX_JOBS: usize = 500;
const MAX_SOURCE_RUNS: usize = 8;
const MAX_JOB_RETRIES: u8 = 3;
pub(super) const MAX_LOGS_IN_FLIGHT: usize = 4;
const BUDGET_EXHAUSTED: &str = "GitHub request budget exhausted";
const PAGE_UNAVAILABLE: &str = "GitHub job listing: service unavailable";
const LOG_UNAVAILABLE: &str = "GitHub job log: service unavailable";

fn managed_failure(error: String) -> String {
    if error.contains("rate limited") {
        BUDGET_EXHAUSTED.to_owned()
    } else {
        error
    }
}

/// Shared across all history, source-tree and log requests in one plan.
pub(crate) struct Budget {
    managed: bool,
    remaining: Cell<u64>,
    retries_left: Cell<u8>,
    cap: u64,
    history: Cell<u64>,
    sources: Cell<u64>,
    logs: Cell<u64>,
    log_retries: Cell<u64>,
}

impl Budget {
    pub(crate) fn new(managed: bool, deadline: Instant) -> Result<Self, String> {
        Self::new_with(managed, || {
            let bytes = get("/rate_limit", deadline, true)?;
            serde_json::from_slice(&bytes).map_err(|_| "Invalid GitHub rate limit".into())
        })
    }

    fn new_with<F>(managed: bool, fetch: F) -> Result<Self, String>
    where
        F: FnOnce() -> Result<Value, String>,
    {
        if !managed {
            return Ok(Self::with_cap(false, 0));
        }
        let response = fetch().map_err(managed_failure)?;
        let core = response
            .get("resources")
            .and_then(|v| v.get("core"))
            .ok_or("Invalid GitHub rate limit")?;
        let limit = core
            .get("limit")
            .and_then(Value::as_u64)
            .filter(|n| *n > 0)
            .ok_or("Invalid GitHub rate limit")?;
        let remaining = core
            .get("remaining")
            .and_then(Value::as_u64)
            .filter(|n| *n <= limit)
            .ok_or("Invalid GitHub rate limit")?;
        let reserve = limit / 2 + limit % 2;
        Ok(Self::with_cap(
            true,
            remaining.saturating_sub(reserve).min(400),
        ))
    }

    fn with_cap(managed: bool, cap: u64) -> Self {
        Self {
            managed,
            remaining: Cell::new(cap),
            retries_left: Cell::new(MAX_JOB_RETRIES),
            cap,
            history: Cell::new(0),
            sources: Cell::new(0),
            logs: Cell::new(0),
            log_retries: Cell::new(0),
        }
    }

    pub(super) fn remaining(&self) -> u64 {
        self.remaining.get()
    }

    pub(super) fn log_calls(&self) -> u64 {
        self.logs.get()
    }

    pub(super) fn usage(&self, unused: usize) -> Value {
        let used =
            self.history.get() + self.sources.get() + self.logs.get() + self.log_retries.get();
        serde_json::json!({
            "cap": self.cap, "used": used, "history": self.history.get(),
            "sources": self.sources.get(), "logs": self.logs.get(),
            "log_retries": self.log_retries.get(), "logs_unused": unused,
        })
    }

    pub(crate) fn exhausted(&self) -> bool {
        self.managed && self.remaining.get() == 0
    }

    fn charge(&self, counter: &Cell<u64>) -> Result<(), &'static str> {
        if self.managed {
            let left = self.remaining.get();
            if left == 0 {
                return Err(BUDGET_EXHAUSTED);
            }
            self.remaining.set(left - 1);
            counter.set(counter.get() + 1);
        }
        Ok(())
    }

    fn request<T>(&self, fetch: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
        self.request_as(&self.history, fetch)
    }

    fn request_as<T>(
        &self,
        counter: &Cell<u64>,
        fetch: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        self.charge(counter)?;
        let result = fetch();
        if self.managed
            && result
                .as_ref()
                .err()
                .is_some_and(|e| e.contains("rate limited"))
        {
            self.remaining.set(0);
            return Err(BUDGET_EXHAUSTED.into());
        }
        result
    }

    // Only a failed job page or log gets a second read. Both attempts spend the
    // same request budget, and every page and log in the plan shares this cap.
    fn history_request<T>(
        &self,
        deadline: Instant,
        mut fetch: impl FnMut() -> Result<T, String>,
    ) -> Result<T, String> {
        let result = self.request(&mut fetch);
        if matches!(
            result.as_ref().err().map(String::as_str),
            Some(PAGE_UNAVAILABLE | LOG_UNAVAILABLE)
        ) && self.retries_left.get() > 0
            && !self.exhausted()
            && Instant::now() < deadline
        {
            self.retries_left.set(self.retries_left.get() - 1);
            return self.request(fetch);
        }
        result
    }
}

struct GhChild(Child);
impl Drop for GhChild {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn valid_repo(repo: &str) -> bool {
    let parts: Vec<_> = repo.split('/').collect();
    parts.len() == 2
        && parts.iter().all(|s| {
            !s.is_empty()
                && *s != "."
                && *s != ".."
                && s.len() <= 100
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        })
}

fn valid_workflow(path: &str) -> bool {
    path.strip_prefix(".github/workflows/").is_some_and(|name| {
        !name.is_empty()
            && name != "."
            && name != ".."
            && name.len() <= 255
            && (name.ends_with(".yml") || name.ends_with(".yaml"))
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
    })
}

fn http_status(code: &str) -> Option<u64> {
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    code.parse().ok()
}

// gh may receive an error body with a message but no status. Only accept its
// single-line status diagnostic, never a number embedded in arbitrary text.
fn gh_status(diagnostic: &str) -> Option<u64> {
    let line = diagnostic.strip_suffix('\n').unwrap_or(diagnostic);
    let message = line
        .strip_suffix('\r')
        .unwrap_or(line)
        .strip_prefix("gh: ")?;
    if message.chars().any(char::is_control) {
        return None;
    }
    if let Some(code) = message.strip_prefix("HTTP ") {
        return http_status(code);
    }
    let (message, code) = message.strip_suffix(')')?.rsplit_once(" (HTTP ")?;
    if message.is_empty() || message.contains("HTTP ") {
        return None;
    }
    http_status(code)
}

// Only fixed categories may enter a public plan. Never copy a URL, diagnostic or API body.
fn request_failure(endpoint: &str, bytes: &[u8], diagnostic: &str) -> String {
    let source = if endpoint.contains("/actions/jobs/") && endpoint.ends_with("/logs") {
        "job log"
    } else if endpoint.contains("/attempts/") && endpoint.contains("/jobs?") {
        "job listing"
    } else if endpoint.contains("/runs?") {
        "workflow history"
    } else if endpoint.contains("/actions/runs/") {
        "run identity"
    } else if endpoint.contains("/actions/workflows/") {
        "workflow identity"
    } else {
        "repository identity"
    };
    let body = serde_json::from_slice::<Value>(bytes).unwrap_or_default();
    let message = body["message"].as_str().unwrap_or_default();
    let cli_status = gh_status(diagnostic);
    let status = match body.get("status") {
        Some(Value::String(code)) => http_status(code),
        Some(code) => code.as_u64(),
        None if body.is_object() || bytes.is_empty() => cli_status,
        None => None,
    };
    let cause = if message.to_ascii_lowercase().contains("rate limit")
        || status == Some(429)
        || cli_status == Some(429)
    {
        "rate limited"
    } else {
        match status {
            Some(401) => "authentication failed",
            Some(403) => "access denied",
            Some(404) => "not found",
            Some(410) => "gone",
            Some(500 | 502 | 503 | 504) if diagnostic.is_empty() || cli_status == status => {
                "service unavailable"
            }
            _ => "request failed",
        }
    };
    format!("GitHub {source}: {cause}")
}

// Limit both wall time and response bytes. gh handles authentication and the HTTPS redirect for
// job logs. The hostname is pinned, no shell or checkout executable is invoked, and no stderr or
// response content is copied into errors. The reader drains concurrently so a full pipe cannot
// prevent the deadline from killing the child.
fn get(endpoint: &str, deadline: Instant, detect_rate_limit: bool) -> Result<Vec<u8>, String> {
    if Instant::now() >= deadline {
        return Err("GitHub request timed out".into());
    }
    let flag = endpoint
        .ends_with("/logs")
        .then(|| crate::gh::log_escape_flag(deadline))
        .flatten();
    if Instant::now() >= deadline {
        return Err("GitHub request timed out".into());
    }
    let mut child = GhChild(
        Command::new("gh")
            .args([
                "api",
                "--hostname",
                "github.com",
                "--method",
                "GET",
                endpoint,
            ])
            // gh refuses ANSI-bearing responses even on a pipe. Job logs
            // stay in memory; none of their contents go to a terminal.
            .args(flag)
            .current_dir("/")
            .env("GH_PROMPT_DISABLED", "1")
            .env("GH_PAGER", "cat")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| "could not start GitHub CLI".to_string())?,
    );
    let mut stdout = child.0.stdout.take().ok_or("GitHub request failed")?;
    let mut stderr = child.0.stderr.take().ok_or("GitHub request failed")?;
    let (err_tx, err_rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let result = (&mut stderr)
            .take((MAX_BODY + 1) as u64)
            .read_to_end(&mut bytes);
        let _ = err_tx.send(result.map(|_| bytes));
    });
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let result = (&mut stdout)
            .take((MAX_BODY + 1) as u64)
            .read_to_end(&mut bytes);
        let _ = tx.send(result.map(|_| bytes));
    });
    let output = rx.recv_timeout(
        deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(15)),
    );
    if output.is_err() {
        let _ = child.0.kill();
        let _ = child.0.wait();
        return Err("GitHub request timed out".into());
    }
    let bytes = output.unwrap().map_err(|_| "GitHub request failed")?;
    if bytes.len() > MAX_BODY {
        let _ = child.0.kill();
        let _ = child.0.wait();
        return Err("GitHub response exceeds limit".into());
    }
    // The pipe may close before the process exits, so continue enforcing the same deadline.
    loop {
        match child.0.try_wait() {
            Ok(Some(status)) if status.success() && bytes.len() <= MAX_BODY => return Ok(bytes),
            Ok(Some(status)) if status.code() == Some(1) => {
                let stderr = err_rx
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .map_err(|_| "GitHub request timed out")?
                    .map_err(|_| "GitHub request failed")?;
                if stderr.len() > MAX_BODY {
                    return Err("GitHub response exceeds limit".into());
                }
                let diagnostic =
                    std::str::from_utf8(&stderr).map_err(|_| "GitHub request failed")?;
                let lower = diagnostic.to_ascii_lowercase();
                if lower.contains("rate limit")
                    || (detect_rate_limit
                        && (lower.contains("http 429") || lower.contains("status 429")))
                {
                    return Err("GitHub request: rate limited".into());
                }
                return Err(request_failure(endpoint, &bytes, diagnostic));
            }
            Ok(Some(_)) | Err(_) => return Err("GitHub request failed".into()),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                let _ = child.0.kill();
                let _ = child.0.wait();
                return Err("GitHub request timed out".into());
            }
        }
    }
}

fn json(endpoint: &str, deadline: Instant, detect_rate_limit: bool) -> Result<Value, String> {
    serde_json::from_slice(&get(endpoint, deadline, detect_rate_limit)?)
        .map_err(|_| "Invalid GitHub response".into())
}

fn object_id(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn source_path(path: &str) -> bool {
    path.split('/').all(|part| {
        !matches!(part, "" | "." | ".." | ".git")
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    })
}

// Read only immutable local objects. No lazy fetch, replacement objects, shell, or working-tree
// files participate in this comparison. Bound the subprocess just like the GitHub request.
// A readable tree with missing paths returns Some with partial or empty output;
// callers must reject that mismatch, not fall back to a remote lookup.
pub(super) fn local_source_tree(
    current: &str,
    paths: &BTreeSet<String>,
    deadline: Instant,
) -> Option<Vec<u8>> {
    local_source_tree_at(current, paths, deadline, std::path::Path::new("."))
}

fn local_source_tree_at(
    current: &str,
    paths: &BTreeSet<String>,
    deadline: Instant,
    root: &std::path::Path,
) -> Option<Vec<u8>> {
    let remaining = deadline.checked_duration_since(Instant::now())?;
    let mut child = GhChild(
        Command::new("git")
            .args([
                "--no-replace-objects",
                "--literal-pathspecs",
                "ls-tree",
                "-z",
                "--full-tree",
                current,
                "--",
            ])
            .args(paths)
            .current_dir(root)
            .env("GIT_NO_LAZY_FETCH", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?,
    );
    let mut stdout = child.0.stdout.take()?;
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let result = (&mut stdout)
            .take((MAX_BODY + 1) as u64)
            .read_to_end(&mut bytes);
        let _ = tx.send(result.map(|_| bytes));
    });
    let bytes = rx
        .recv_timeout(remaining.min(Duration::from_secs(15)))
        .ok()?
        .ok()?;
    if bytes.len() > MAX_BODY {
        return None;
    }
    loop {
        match child.0.try_wait() {
            Ok(Some(status)) => return status.success().then_some(bytes),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => return None,
        }
    }
}

pub(crate) fn source_matches(
    repo: &str,
    sha: &str,
    workflow: &str,
    setup: &BTreeSet<String>,
    current: &str,
    deadline: Instant,
    budget: &Budget,
) -> bool {
    if !valid_repo(repo)
        || !object_id(sha)
        || !object_id(current)
        || !valid_workflow(workflow)
        || !setup.iter().all(|path| source_path(path))
    {
        return false;
    }
    let mut paths = setup.clone();
    paths.insert(workflow.to_owned());
    let Some(local) = local_source_tree(current, &paths, deadline) else {
        return false;
    };
    source_matches_with(repo, sha, workflow, setup, &local, |endpoint| {
        budget.request_as(&budget.sources, || json(endpoint, deadline, budget.managed))
    })
}

fn source_matches_with<F>(
    repo: &str,
    sha: &str,
    workflow: &str,
    setup: &BTreeSet<String>,
    local: &[u8],
    mut fetch: F,
) -> bool
where
    F: FnMut(&str) -> Result<Value, String>,
{
    if !valid_repo(repo)
        || !object_id(sha)
        || !valid_workflow(workflow)
        || !setup.iter().all(|path| source_path(path))
    {
        return false;
    }
    let mut paths = setup.clone();
    paths.insert(workflow.to_owned());
    let Some(records) = local.strip_suffix(&[0]) else {
        return false;
    };
    let mut expected = BTreeMap::new();
    for record in records.split(|b| *b == 0) {
        let Some((meta, path)) = std::str::from_utf8(record)
            .ok()
            .and_then(|s| s.split_once('\t'))
        else {
            return false;
        };
        let mut fields = meta.split(' ');
        let (Some(mode), Some(kind), Some(oid), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return false;
        };
        if !paths.contains(path)
            || !object_id(oid)
            || !matches!(
                (mode, kind),
                ("100644" | "100755", "blob") | ("040000", "tree")
            )
            || expected
                .insert(
                    path.to_owned(),
                    (mode.to_owned(), kind.to_owned(), oid.to_owned()),
                )
                .is_some()
        {
            return false;
        }
    }
    if paths.iter().any(|p| !expected.contains_key(p))
        || !expected.get(workflow).is_some_and(|(mode, kind, _)| {
            matches!(mode.as_str(), "100644" | "100755") && kind == "blob"
        })
    {
        return false;
    }

    let base = format!("/repos/{repo}/git");
    let Ok(commit) = fetch(&format!("{base}/commits/{sha}")) else {
        return false;
    };
    let Some(root) = commit
        .get("tree")
        .and_then(|v| v.get("sha"))
        .and_then(Value::as_str)
    else {
        return false;
    };
    if commit.get("sha").and_then(Value::as_str) != Some(sha) || !object_id(root) {
        return false;
    }
    // Nonrecursive tree requests stay proportional to the declared paths, even for very
    // large repositories. A directory's OID commits to all of its descendants.
    let mut cache: BTreeMap<String, BTreeMap<String, (String, String, String)>> = BTreeMap::new();
    for path in &paths {
        let mut tree_oid = root.to_owned();
        let mut components = path.split('/').peekable();
        while let Some(component) = components.next() {
            if !cache.contains_key(&tree_oid) {
                if cache.len() >= 128 {
                    return false;
                }
                let Ok(tree) = fetch(&format!("{base}/trees/{tree_oid}")) else {
                    return false;
                };
                if tree.get("sha").and_then(Value::as_str) != Some(tree_oid.as_str())
                    || tree.get("truncated").and_then(Value::as_bool) != Some(false)
                {
                    return false;
                }
                let Some(entries) = tree.get("tree").and_then(Value::as_array) else {
                    return false;
                };
                let mut children = BTreeMap::new();
                for entry in entries {
                    let (Some(name), Some(mode), Some(kind), Some(oid)) = (
                        entry.get("path").and_then(Value::as_str),
                        entry.get("mode").and_then(Value::as_str),
                        entry.get("type").and_then(Value::as_str),
                        entry.get("sha").and_then(Value::as_str),
                    ) else {
                        return false;
                    };
                    if name.is_empty()
                        || name == "."
                        || name == ".."
                        || name.contains('/')
                        || name.chars().any(char::is_control)
                        || !object_id(oid)
                        || !matches!(
                            (mode, kind),
                            ("100644" | "100755" | "120000", "blob")
                                | ("040000", "tree")
                                | ("160000", "commit")
                        )
                        || children
                            .insert(
                                name.to_owned(),
                                (mode.to_owned(), kind.to_owned(), oid.to_owned()),
                            )
                            .is_some()
                    {
                        return false;
                    }
                }
                cache.insert(tree_oid.clone(), children);
            }
            let Some((mode, kind, oid)) = cache
                .get(&tree_oid)
                .and_then(|entries| entries.get(component))
            else {
                return false;
            };
            if components.peek().is_some() {
                if mode != "040000" || kind != "tree" {
                    return false;
                }
                tree_oid = oid.clone();
            } else if expected.get(path) != Some(&(mode.clone(), kind.clone(), oid.clone())) {
                return false;
            }
        }
    }
    true
}

fn num(v: &Value, key: &str) -> Result<u64, String> {
    v.get(key)
        .and_then(Value::as_u64)
        .filter(|n| *n > 0)
        .ok_or_else(|| "Incomplete GitHub response".into())
}
fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 1024 && !s.chars().any(char::is_control))
        .ok_or_else(|| "Incomplete GitHub response".into())
}
fn repository_id(v: &Value, key: &str) -> Result<u64, String> {
    num(v.get(key).ok_or("Incomplete GitHub response")?, "id")
}
fn sha(v: &Value) -> Result<String, String> {
    let s = text(v, "head_sha")?;
    if s.len() != 40 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Invalid GitHub response".into());
    }
    Ok(s.to_ascii_lowercase())
}

fn trusted_pr_actor(run: &Value) -> bool {
    let eligible = |actor: &Value| {
        text(actor, "login")
            .ok()
            .is_some_and(|login| !login.to_ascii_lowercase().starts_with("dependabot"))
    };
    run.get("actor").is_some_and(eligible) && run.get("triggering_actor").is_none_or(eligible)
}

// GitHub returns UTC timestamps. Reject alternate or malformed forms rather than guessing.
fn timestamp(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let n = |a: usize, z: usize| -> Option<i64> {
        let digits = &b[a..z];
        if !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(digits).ok()?.parse().ok()
    };
    let (y, m, d, h, min, sec) = (
        n(0, 4)?,
        n(5, 7)?,
        n(8, 10)?,
        n(11, 13)?,
        n(14, 16)?,
        n(17, 19)?,
    );
    if y < 1970 || !(1..=12).contains(&m) || h > 23 || min > 59 || sec > 59 {
        return None;
    }
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if d < 1 || d > days[(m - 1) as usize] {
        return None;
    }
    let yy = y - i64::from(m <= 2);
    let era = yy / 400;
    let yoe = yy - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let days_since_epoch = era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
    u64::try_from(days_since_epoch * 86400 + h * 3600 + min * 60 + sec).ok()
}

fn job_seconds(job: &Value) -> Option<u64> {
    let start = timestamp(job.get("started_at")?.as_str()?)?;
    timestamp(job.get("completed_at")?.as_str()?)?.checked_sub(start)
}

trait Pages {
    fn one(&mut self, endpoint: &str) -> Result<Value, String>;

    fn planner_log(&mut self, repo: &str, id: u64) -> Option<String> {
        self.one(&format!("/repos/{repo}/actions/jobs/{id}/logs"))
            .ok()?
            .as_str()
            .map(str::to_owned)
    }

    fn many(&mut self, endpoints: &[String]) -> Vec<Result<Value, String>> {
        endpoints.iter().map(|path| self.one(path)).collect()
    }
}

impl<F: FnMut(&str) -> Result<Value, String>> Pages for F {
    fn one(&mut self, endpoint: &str) -> Result<Value, String> {
        self(endpoint)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Planned<'a> {
    pub legs: &'a BTreeSet<&'a str>,
    pub planner: Option<&'a str>,
}

struct HistoryScope<'a> {
    budget: &'a Budget,
    planned: Option<Planned<'a>>,
}

impl Budget {
    fn history_scope<'a>(&'a self, planned: Option<Planned<'a>>) -> HistoryScope<'a> {
        HistoryScope {
            budget: self,
            planned: planned.filter(|p| self.managed && !p.legs.is_empty()),
        }
    }
}

struct GitHubPages<'a> {
    budget: &'a Budget,
    deadline: Instant,
}

// A queue hint is optional. Spend one request at most and leave the rest
// of the discovery window for verifying ordinary sources.
fn hint_deadline(now: Instant, end: Instant) -> Instant {
    now + (end.saturating_duration_since(now) / 4).min(Duration::from_secs(5))
}

impl Pages for GitHubPages<'_> {
    fn planner_log(&mut self, repo: &str, id: u64) -> Option<String> {
        let now = Instant::now();
        let deadline = hint_deadline(now, self.deadline);
        if deadline <= now {
            return None;
        }
        job_log_with(repo, id, |endpoint| {
            self.budget
                .request_as(&self.budget.logs, || get(endpoint, deadline, true))
        })
        .ok()
    }

    fn one(&mut self, endpoint: &str) -> Result<Value, String> {
        self.budget.history_request(self.deadline, || {
            json(endpoint, self.deadline, self.budget.managed)
        })
    }

    fn many(&mut self, endpoints: &[String]) -> Vec<Result<Value, String>> {
        let deadline = self.deadline;
        history_pages_with(endpoints, deadline, self.budget, Instant::now, |endpoint| {
            json(endpoint, deadline, true)
        })
    }
}

pub(super) fn recent(
    repo: &str,
    workflow: &str,
    current_run: u64,
    max_age: u64,
    deadline: Instant,
    budget: &Budget,
    planned: Option<Planned<'_>>,
) -> Result<Vec<PastJob>, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "Invalid system clock")?
        .as_secs();
    recent_with(
        repo,
        workflow,
        current_run,
        max_age,
        now,
        budget.history_scope(planned),
        GitHubPages { budget, deadline },
    )
}

// A queue that omitted a leg names the recording it used. A citation can
// only select a job in the verified history, never provide a URL to fetch
// or stand in for the job's own receipts and intervening outcomes.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Citation {
    run: u64,
    job: u64,
}

fn queue_sources<'a>(
    fetch: &mut impl Pages,
    repo: &str,
    queue: u64,
    scope: &HistoryScope<'a>,
    jobs: &[PastJob],
) -> Option<BTreeMap<&'a str, Citation>> {
    let Planned {
        legs,
        planner: Some(planner),
    } = scope.planned?
    else {
        return None;
    };
    let mut missing = legs.clone();
    let mut plan = None;
    for job in jobs.iter().filter(|job| job.run_id == queue) {
        missing.remove(job.name.as_str());
        if job.name == planner && (!job.success || plan.replace(job.job_id).is_some()) {
            return None;
        }
    }
    if missing.is_empty() || scope.budget.remaining() <= scope.budget.cap.div_ceil(2) {
        return None;
    }
    let log = fetch.planner_log(repo, plan?)?;
    let prefix = format!("https://github.com/{repo}/actions/runs/");
    let mut hints = BTreeMap::new();
    for line in log.lines() {
        let Some((stamp, row)) = line.split_once(" stoop: ci-plan-v1 ") else {
            continue;
        };
        if !stamp.ends_with('Z') || !stamp.contains('T') || stamp.contains(' ') {
            continue;
        }
        let row: Value = serde_json::from_str(row).ok()?;
        let entry = &row["entry"];
        if row["what_if"] != false || entry["decision"] != "skip" || entry["would_skip"] != true {
            continue;
        }
        let Some(&name) = missing.get(entry["name"].as_str()?) else {
            continue;
        };
        let (run, job) = entry["log"]
            .as_str()?
            .strip_prefix(&prefix)?
            .split_once("/job/")?;
        let id = |s: &str| {
            (!s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()))
                .then(|| s.parse::<u64>().ok())
                .flatten()
        };
        let source = Citation {
            run: id(run)?,
            job: id(job)?,
        };
        if hints.insert(name, source).is_some() {
            return None;
        }
    }
    Some(hints)
}

fn recent_with(
    repo: &str,
    workflow: &str,
    current_run: u64,
    max_age: u64,
    now: u64,
    scope: HistoryScope<'_>,
    mut fetch: impl Pages,
) -> Result<Vec<PastJob>, String> {
    let managed = scope.budget.managed;
    if !valid_repo(repo) || !valid_workflow(workflow) || current_run == 0 {
        return Err("Invalid GitHub history request".into());
    }
    let base = format!("/repos/{repo}");
    let r = fetch.one(&base)?;
    let repo_id = num(&r, "id")?;
    if !text(&r, "full_name")?.eq_ignore_ascii_case(repo) {
        return Err("GitHub repository mismatch".into());
    }
    let current = fetch.one(&format!("{base}/actions/runs/{current_run}"))?;
    let workflow_id = num(&current, "workflow_id")?;
    if num(&current, "id")? != current_run
        || repository_id(&current, "repository")? != repo_id
        || text(&current, "path")? != workflow
    {
        return Err("GitHub workflow mismatch".into());
    }
    let wf = fetch.one(&format!("{base}/actions/workflows/{workflow_id}"))?;
    if num(&wf, "id")? != workflow_id || text(&wf, "path")? != workflow {
        return Err("GitHub workflow mismatch".into());
    }
    // A busy queue can finish many workflows between a merge and the
    // corresponding push. The SHA only guides the search; it proves no job.
    let pushed = if managed
        && current["event"] == "push"
        && repository_id(&current, "head_repository").ok() == Some(repo_id)
    {
        sha(&current).ok()
    } else {
        None
    };
    let mut queue_sha = pushed.as_deref();
    let mut queue_run = None;
    let mut citations = BTreeMap::new();
    let cutoff = now.saturating_sub(max_age);
    let mut out = Vec::new();
    let mut seen_runs = HashSet::new();
    let mut previous_time = u64::MAX;
    let mut source_runs = 0usize;
    let mut control_runs = 0usize;
    let mut idle_runs = 0usize;
    let mut finished = false;
    'pages: for page in 1..=MAX_RUN_PAGES {
        let listing = fetch.one(&format!("{base}/actions/workflows/{workflow_id}/runs?status=completed&per_page={RUNS_PER_PAGE}&page={page}"))?;
        let total = listing
            .get("total_count")
            .and_then(Value::as_u64)
            .ok_or("Incomplete GitHub response")?;
        let runs = listing
            .get("workflow_runs")
            .and_then(Value::as_array)
            .ok_or("Incomplete GitHub response")?;
        if runs.len() > RUNS_PER_PAGE {
            return Err("Invalid GitHub response".into());
        }
        let mut older = false;
        let mut cancelled_rerun = false;
        let mut extended_to = None;
        let mut cited_only = false;
        let mut pending = runs.as_slice();
        while let Some((run, rest)) = pending.split_first() {
            pending = rest;
            let created_at = text(run, "created_at")?;
            let created = timestamp(created_at).ok_or("Invalid GitHub timestamp")?;
            if created > previous_time {
                return Err("Unordered GitHub history".into());
            }
            previous_time = created;
            let id = num(run, "id")?;
            if !seen_runs.insert(id) {
                return Err("Duplicate GitHub run".into());
            }
            if created > now {
                return Err("Future GitHub run".into());
            }
            if created < cutoff {
                older = true;
                continue;
            }
            if id == current_run || cancelled_rerun {
                continue;
            }
            let event = text(run, "event")?;
            let is_pr = event == "pull_request";
            if !matches!(event, "push" | "merge_group") && !(managed && is_pr) {
                continue;
            }
            // PR heads do not establish the merge checkout. Only same-repository runs
            // by a known, non-Dependabot actor may be considered for receipt binding.
            if is_pr
                && (repository_id(run, "repository").ok() != Some(repo_id)
                    || repository_id(run, "head_repository").ok() != Some(repo_id)
                    || !trusted_pr_actor(run))
            {
                continue;
            }
            if num(run, "workflow_id")? != workflow_id
                || text(run, "path")? != workflow
                || repository_id(run, "repository")? != repo_id
                || repository_id(run, "head_repository")? != repo_id
                || text(run, "status")? != "completed"
            {
                return Err("Inconsistent GitHub run".into());
            }
            let attempt = num(run, "run_attempt")?;
            let commit = sha(run)?;
            let conclusion = text(run, "conclusion")?;
            let exact_queue = event == "merge_group"
                && attempt == 1
                && conclusion == "success"
                && queue_sha == Some(commit.as_str());
            if exact_queue {
                queue_sha = None;
            }
            // An optional older run must fit through its final identity read.
            // Keep at least half the cap for checking sources and their logs.
            if extended_to.is_some()
                || (control_runs > 0 && source_runs + control_runs >= MAX_SOURCE_RUNS)
            {
                let pages = MAX_JOBS.div_ceil(jobs_per_page(attempt)) as u64;
                let reads = pages + 1 + u64::from(scope.budget.retries_left.get());
                if scope.budget.remaining() < reads + scope.budget.cap.div_ceil(2) {
                    finished = true;
                    break 'pages;
                }
            }
            let mut cancelled = conclusion == "cancelled";
            let mut ids = HashSet::new();
            let mut fetched = 0usize;
            let mut expected: Option<usize> = None;
            let mut all_idle = true;
            let mut planned_idle = true;
            let mut observe = |name: &str, idle: bool| {
                all_idle &= idle;
                if !idle && planned_idle {
                    planned_idle = scope.planned.is_some_and(|p| !p.legs.contains(name));
                }
            };
            let width = jobs_per_page(attempt);
            let job_path = |page| {
                format!(
                    "{base}/actions/runs/{id}/attempts/{attempt}/jobs?per_page={width}&page={page}"
                )
            };
            let mut pages = Vec::new().into_iter();
            for job_page in 1..=MAX_JOBS.div_ceil(width) {
                // Only a validated total proves more pages are mandatory. Keep at most
                // one wave in memory; read any short-page tail one page at a time.
                if managed && pages.as_slice().is_empty() {
                    let last = expected.unwrap_or(0).div_ceil(width);
                    if job_page < last {
                        let end = last.min(job_page + MAX_LOGS_IN_FLIGHT - 1);
                        let paths: Vec<_> = (job_page..=end).map(job_path).collect();
                        pages = fetch.many(&paths).into_iter();
                        if pages.len() != paths.len() {
                            return Err("Incomplete GitHub jobs".into());
                        }
                    }
                }
                let listing = pages
                    .next()
                    .unwrap_or_else(|| fetch.one(&job_path(job_page)))?;
                let total = listing
                    .get("total_count")
                    .and_then(Value::as_u64)
                    .ok_or("Incomplete GitHub response")? as usize;
                if total > MAX_JOBS || expected.is_some_and(|n| n != total) {
                    return Err("Incomplete GitHub jobs".into());
                }
                expected = Some(total);
                let jobs = listing
                    .get("jobs")
                    .and_then(Value::as_array)
                    .ok_or("Incomplete GitHub response")?;
                if jobs.len() > width || fetched + jobs.len() > total {
                    return Err("Invalid GitHub jobs".into());
                }
                for job in jobs {
                    let job_id = num(job, "id")?;
                    if !ids.insert(job_id)
                        || num(job, "run_id")? != id
                        || num(job, "run_attempt")? != attempt
                        || (job.get("head_sha").is_some()
                            && !text(job, "head_sha")?.eq_ignore_ascii_case(&commit))
                    {
                        return Err("Inconsistent GitHub job".into());
                    }
                    let name = text(job, "name")?;
                    let status = text(job, "status")?;
                    let job_conclusion =
                        job.get("conclusion").and_then(Value::as_str).unwrap_or("");
                    cancelled |= job_conclusion == "cancelled";
                    // Skipped matrices can share an unevaluated name. Their IDs still
                    // count for pagination, but none can supply execution evidence.
                    if status == "completed" && job_conclusion == "skipped" {
                        let idle = job
                            .get("steps")
                            .is_none_or(|steps| steps.as_array().is_some_and(Vec::is_empty));
                        observe(name, idle);
                        continue;
                    }
                    let steps = job
                        .get("steps")
                        .and_then(Value::as_array)
                        .ok_or("Incomplete GitHub steps")?;
                    let mut step_names = Vec::new();
                    let mut step_numbers = HashSet::new();
                    let mut steps_success = true;
                    for step in steps {
                        if !step_numbers.insert(num(step, "number")?) {
                            return Err("Invalid GitHub steps".into());
                        }
                        let step_name = text(step, "name")?;
                        let step_status = text(step, "status")?;
                        let step_conclusion =
                            step.get("conclusion").and_then(Value::as_str).unwrap_or("");
                        if step_status != "completed"
                            || !matches!(step_conclusion, "success" | "skipped")
                        {
                            steps_success = false;
                        }
                        if step_status == "completed" && step_conclusion == "success" {
                            step_names.push(step_name.to_owned());
                        }
                    }
                    let inert = attempt == 1 && super::cancelled_before_assignment(job);
                    observe(name, inert);
                    // Only cited jobs add sources. Retain every other row
                    // for vetoes, including those between a newer replay
                    // and the command that originally produced its pass.
                    let source = if cited_only {
                        citations.get(name)
                            == Some(&Citation {
                                run: id,
                                job: job_id,
                            })
                    } else {
                        extended_to.is_none_or(|target| target == id)
                    };
                    let success = source
                        && status == "completed"
                        && job_conclusion == "success"
                        && steps_success
                        && !step_names.is_empty();
                    out.push(PastJob {
                        run_id: id,
                        attempt,
                        job_id,
                        sha: if is_pr { String::new() } else { commit.clone() },
                        pr_head: is_pr.then(|| commit.clone()),
                        name: name.to_owned(),
                        url: format!("https://github.com/{repo}/actions/runs/{id}/job/{job_id}"),
                        elapsed: if managed && success {
                            job_seconds(job)
                        } else {
                            None
                        },
                        success,
                        inert,
                        steps: step_names,
                    });
                }
                fetched += jobs.len();
                if fetched == total {
                    break;
                }
                if jobs.is_empty() {
                    return Err("Incomplete GitHub jobs".into());
                }
            }
            if fetched != expected.unwrap_or(0) {
                return Err("Incomplete GitHub jobs".into());
            }
            // A rerun may have started while its jobs were paged. Do not use an older attempt.
            let final_run = fetch.one(&format!("{base}/actions/runs/{id}"))?;
            if num(&final_run, "id")? != id
                || num(&final_run, "run_attempt")? != attempt
                || num(&final_run, "workflow_id")? != workflow_id
                || text(&final_run, "path")? != workflow
                || repository_id(&final_run, "repository")? != repo_id
                || repository_id(&final_run, "head_repository")? != repo_id
                || text(&final_run, "status")? != "completed"
                || text(&final_run, "conclusion")? != conclusion
                || text(&final_run, "event")? != event
                || text(&final_run, "created_at")? != created_at
                || sha(&final_run)? != commit
                || (is_pr && !trusted_pr_actor(&final_run))
            {
                return Err("GitHub run changed during lookup".into());
            }
            if exact_queue && extended_to.is_none() {
                queue_run = Some(id);
            }
            // The latest attempt can omit a job that failed on an earlier attempt.
            // Keep this attempt's verified rows, but never look past a cancelled
            // rerun for an older pass. Still validate the rest of this run page.
            if attempt > 1 && cancelled {
                cancelled_rerun = true;
                continue;
            }
            // Charge every page and the final identity before deciding. Only
            // discount unrelated work while history has used less than half
            // the cap. Keep every row for the planner's later veto checks.
            let idle = all_idle
                || (planned_idle && scope.budget.history.get() < scope.budget.cap.div_ceil(2));
            if idle && fetched > 0 && idle_runs < MAX_SOURCE_RUNS {
                if !all_idle {
                    control_runs += 1;
                }
                idle_runs += 1;
                continue;
            }
            source_runs += 1;
            if source_runs == MAX_SOURCE_RUNS {
                // Only spend unused idle slots on a known target on this
                // page. Process every intervening row through the same
                // identity, age, pagination and cancelled-rerun checks.
                let tail = &pending[..pending.len().min(MAX_SOURCE_RUNS - idle_runs)];
                let same_workflow = |r: &Value| {
                    r["workflow_id"] == workflow_id
                        && r["path"] == workflow
                        && repository_id(r, "repository").ok() == Some(repo_id)
                        && repository_id(r, "head_repository").ok() == Some(repo_id)
                };
                let target = if let Some(wanted) = queue_sha {
                    tail.iter().position(|r| {
                        r["event"] == "merge_group"
                            && r["conclusion"] == "success"
                            && r["run_attempt"] == 1
                            && same_workflow(r)
                            && sha(r).as_deref() == Ok(wanted)
                    })
                } else if let (Some(queue), Some(planned)) = (queue_run, scope.planned) {
                    // Each extra run can add a veto log for every eligible
                    // leg, including replays with much older origins. Don't
                    // pursue a hint whose fan-out alone could exceed the cap.
                    let depth =
                        scope.budget.remaining().saturating_sub(1) as usize / planned.legs.len();
                    let tail = &tail[..tail.len().min(depth)];
                    if tail.is_empty() {
                        finished = true;
                        break 'pages;
                    }
                    citations =
                        queue_sources(&mut fetch, repo, queue, &scope, &out).unwrap_or_default();
                    let usable = |r: &Value| {
                        same_workflow(r)
                            && (matches!(r["event"].as_str(), Some("push" | "merge_group"))
                                || (r["event"] == "pull_request" && trusted_pr_actor(r)))
                            && r["created_at"]
                                .as_str()
                                .and_then(timestamp)
                                .is_some_and(|t| t >= cutoff)
                    };
                    citations.retain(|_, source| {
                        tail.iter().any(|r| r["id"] == source.run && usable(r))
                    });
                    cited_only = true;
                    tail.iter()
                        .rposition(|r| citations.values().any(|c| r["id"] == c.run))
                } else {
                    None
                };
                let Some(index) = target else {
                    finished = true;
                    break 'pages;
                };
                extended_to = Some(num(&tail[index], "id")?);
                pending = &tail[..=index];
            }
        }
        if extended_to.is_some() || older {
            finished = true;
            break;
        }
        if runs.len() < RUNS_PER_PAGE {
            if total > ((page - 1) * RUNS_PER_PAGE + runs.len()) as u64 {
                return Err("Incomplete GitHub runs".into());
            }
            finished = true;
            break;
        }
        if cancelled_rerun {
            finished = true;
            break;
        }
    }
    if !finished {
        return Err("GitHub history exceeds page limit".into());
    }
    Ok(out)
}

fn is_log(bytes: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    if s.contains('\0') {
        return false;
    }
    // An Actions job log is timestamped text, not an API error page, JSON object or empty 200.
    s.lines().any(|line| {
        let Some((stamp, rest)) = line.split_once(' ') else {
            return false;
        };
        let Some((date, fraction)) = stamp.split_once('.') else {
            return false;
        };
        let Some(frac) = fraction.strip_suffix('Z') else {
            return false;
        };
        !frac.is_empty()
            && frac.bytes().all(|b| b.is_ascii_digit())
            && timestamp(&format!("{date}Z")).is_some()
            && !rest.trim().is_empty()
    })
}

// Prepare each timely, validated log on its fetch worker. The caller handles
// ready results in arrival order and gets the final decisions in request order.
pub(super) fn job_logs<T, P: Send>(
    repo: &str,
    ids: &[u64],
    deadline: Instant,
    budget: &Budget,
    prepare: impl Fn(usize, &str) -> P + Sync,
    ready: impl FnMut(usize, String, P) -> T,
) -> Vec<Result<T, &'static str>> {
    job_logs_with(
        repo,
        ids,
        (deadline, budget),
        Instant::now,
        |endpoint| get(endpoint, deadline, true),
        prepare,
        ready,
    )
}

fn job_logs_with<T, P: Send>(
    repo: &str,
    ids: &[u64],
    limits: (Instant, &Budget),
    now: impl Fn() -> Instant + Sync,
    fetch: impl Fn(&str) -> Result<Vec<u8>, String> + Sync,
    prepare: impl Fn(usize, &str) -> P + Sync,
    ready: impl FnMut(usize, String, P) -> T,
) -> Vec<Result<T, &'static str>> {
    job_reads_with(
        JobRead::Log,
        ids.len(),
        limits,
        now,
        |i| {
            job_log_with(repo, ids[i], |endpoint| {
                fetch(endpoint).map_err(managed_failure)
            })
        },
        |i, log| prepare(i, log.as_str()),
        ready,
    )
}

fn history_pages_with(
    endpoints: &[String],
    deadline: Instant,
    budget: &Budget,
    now: impl Fn() -> Instant + Sync,
    fetch: impl Fn(&str) -> Result<Value, String> + Sync,
) -> Vec<Result<Value, String>> {
    job_reads_with(
        JobRead::Page,
        endpoints.len(),
        (deadline, budget),
        now,
        |i| fetch(&endpoints[i]).map_err(managed_failure),
        |_, _| (),
        |_, page, ()| page,
    )
}

enum JobRead {
    Page,
    Log,
}

// Charge and settle whole waves on the caller. No worker owns a budget,
// and a throttle anywhere in a wave precludes both retries and new work.
fn job_reads_with<T: Send, E: Send + AsRef<str> + From<&'static str>, P: Send, R>(
    kind: JobRead,
    count: usize,
    (deadline, budget): (Instant, &Budget),
    now: impl Fn() -> Instant + Sync,
    fetch: impl Fn(usize) -> Result<T, E> + Sync,
    prepare: impl Fn(usize, &T) -> P + Sync,
    mut ready: impl FnMut(usize, T, P) -> R,
) -> Vec<Result<R, E>> {
    let (calls, retry_calls, timeout, unavailable) = match kind {
        JobRead::Page => (
            &budget.history,
            &budget.history,
            "GitHub request timed out",
            PAGE_UNAVAILABLE,
        ),
        JobRead::Log => (
            &budget.logs,
            &budget.log_retries,
            "budget exhausted",
            LOG_UNAVAILABLE,
        ),
    };
    let mut results: Vec<_> = (0..count).map(|_| None).collect();
    let mut pending: std::collections::VecDeque<_> = (0..count).map(|i| (i, false)).collect();
    while !pending.is_empty() && !budget.exhausted() {
        if now() >= deadline {
            for (i, _) in pending {
                results[i] = Some(Err(E::from(timeout)));
            }
            break;
        }
        std::thread::scope(|scope| {
            let (tx, rx) = mpsc::channel();
            let mut wave = Vec::with_capacity(MAX_LOGS_IN_FLIGHT);
            while wave.len() < MAX_LOGS_IN_FLIGHT && now() < deadline && !budget.exhausted() {
                let Some((i, retry)) = pending.pop_front() else {
                    break;
                };
                if retry {
                    budget.retries_left.set(budget.retries_left.get() - 1);
                }
                let counter = if retry { retry_calls } else { calls };
                budget.charge(counter).expect("checked request budget");
                let (now, fetch, prepare) = (&now, &fetch, &prepare);
                let tx = tx.clone();
                scope.spawn(move || {
                    let result = if now() >= deadline {
                        Err(E::from(timeout))
                    } else {
                        fetch(i)
                    };
                    // Stamp the fetch before preparation. Even a late throttle
                    // must stop subsequent work on the caller.
                    let timely = now() < deadline;
                    let throttled = result
                        .as_ref()
                        .is_err_and(|e| e.as_ref() == BUDGET_EXHAUSTED);
                    let result = if timely {
                        result.map(|data| {
                            let prepared = prepare(i, &data);
                            (data, prepared)
                        })
                    } else {
                        Err(E::from(timeout))
                    };
                    let _ = tx.send((i, result, throttled));
                });
                wave.push((i, retry));
            }
            drop(tx);
            for (i, result, throttled) in rx {
                if throttled {
                    budget.remaining.set(0);
                }
                results[i] = Some(result.map(|(data, prepared)| ready(i, data, prepared)));
            }
            // Retry in request order, after every possible rate-limit reply.
            let mut retries = 0;
            for (i, retry) in wave {
                if matches!(&results[i], Some(Err(e)) if e.as_ref() == unavailable)
                    && !retry
                    && retries < budget.retries_left.get()
                {
                    pending.insert(retries as usize, (i, true));
                    retries += 1;
                }
            }
        });
    }
    results
        .into_iter()
        .map(|result| result.unwrap_or_else(|| Err(E::from(BUDGET_EXHAUSTED))))
        .collect()
}

pub(crate) fn job_log(
    repo: &str,
    job_id: u64,
    deadline: Instant,
    budget: &Budget,
) -> Result<String, &'static str> {
    if budget.managed {
        return job_logs(
            repo,
            &[job_id],
            deadline,
            budget,
            |_, _| (),
            |_, log, ()| log,
        )
        .pop()
        .unwrap();
    }
    job_log_with(repo, job_id, |endpoint| {
        budget.history_request(deadline, || get(endpoint, deadline, false))
    })
}

fn job_log_with<F>(repo: &str, job_id: u64, fetch: F) -> Result<String, &'static str>
where
    F: FnOnce(&str) -> Result<Vec<u8>, String>,
{
    if !valid_repo(repo) || job_id == 0 {
        return Err("GitHub job log: request failed");
    }
    let bytes =
        fetch(&format!("/repos/{repo}/actions/jobs/{job_id}/logs")).map_err(|err| {
            match err.as_str() {
                "GitHub request budget exhausted" => "GitHub request budget exhausted",
                "GitHub job log: rate limited" => "GitHub job log: rate limited",
                "GitHub job log: authentication failed" => "GitHub job log: authentication failed",
                "GitHub job log: access denied" => "GitHub job log: access denied",
                "GitHub job log: not found" => "GitHub job log: not found",
                "GitHub job log: gone" => "GitHub job log: gone",
                "GitHub job log: service unavailable" => "GitHub job log: service unavailable",
                "GitHub request timed out" => "GitHub job log: timed out",
                "GitHub response exceeds limit" => "GitHub job log: too large",
                "could not start GitHub CLI" => "GitHub job log: GitHub CLI unavailable",
                _ => "GitHub job log: request failed",
            }
        })?;
    if !is_log(&bytes) {
        return Err("GitHub job log: invalid content");
    }
    String::from_utf8(bytes).map_err(|_| "GitHub job log: invalid content")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::HashMap;

    const REPO: &str = "example/project";
    const WORKFLOW: &str = ".github/workflows/ci.yml";
    const NOW: u64 = 1_704_153_600;

    struct SourceFixture {
        root: std::path::PathBuf,
        sha: String,
        setup: BTreeSet<String>,
        local: Vec<u8>,
        responses: HashMap<String, Value>,
    }

    impl Drop for SourceFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    impl SourceFixture {
        fn new() -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let root = std::env::temp_dir().join(format!(
                "stoop-source-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(root.join(".github/workflows")).unwrap();
            std::fs::create_dir_all(root.join("scripts/nested")).unwrap();
            std::fs::create_dir_all(root.join("config/nested")).unwrap();
            std::fs::write(root.join(WORKFLOW), "name: CI\n").unwrap();
            std::fs::write(root.join("scripts/nested/install.sh"), "install\n").unwrap();
            std::fs::write(root.join("config/nested/setup.sh"), "setup\n").unwrap();
            let git = |args: &[&str]| {
                let out = Command::new("git")
                    .current_dir(&root)
                    .args(args)
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .output()
                    .unwrap();
                assert!(out.status.success());
                out.stdout
            };
            git(&["init", "-q"]);
            git(&["add", "."]);
            git(&[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "-qm",
                "fixture",
            ]);
            let sha = String::from_utf8(git(&["rev-parse", "HEAD"]))
                .unwrap()
                .trim()
                .to_owned();
            let root_oid = String::from_utf8(git(&["rev-parse", "HEAD^{tree}"]))
                .unwrap()
                .trim()
                .to_owned();
            let setup = BTreeSet::from(["scripts".to_owned(), "config/nested/setup.sh".to_owned()]);
            let mut paths = setup.clone();
            paths.insert(WORKFLOW.to_owned());
            let local = local_source_tree_at(
                &sha,
                &paths,
                Instant::now() + Duration::from_secs(10),
                &root,
            )
            .unwrap();
            let mut responses = HashMap::new();
            responses.insert(
                format!("/repos/{REPO}/git/commits/{sha}"),
                json!({
                    "sha": sha, "tree": {"sha": root_oid}
                }),
            );
            let mut pending = vec![root_oid];
            while let Some(oid) = pending.pop() {
                let bytes = git(&["ls-tree", "-z", &oid]);
                let mut entries = Vec::new();
                for record in bytes.split(|b| *b == 0).filter(|row| !row.is_empty()) {
                    let (meta, name) = std::str::from_utf8(record)
                        .unwrap()
                        .split_once('\t')
                        .unwrap();
                    let mut fields = meta.split(' ');
                    let mode = fields.next().unwrap();
                    let kind = fields.next().unwrap();
                    let child = fields.next().unwrap();
                    if kind == "tree" {
                        pending.push(child.to_owned());
                    }
                    entries.push(json!({"path": name, "mode": mode, "type": kind, "sha": child}));
                }
                responses.insert(
                    format!("/repos/{REPO}/git/trees/{oid}"),
                    json!({"sha": oid, "truncated": false, "tree": entries}),
                );
            }
            Self {
                root,
                sha,
                setup,
                local,
                responses,
            }
        }

        fn check(&self, responses: &HashMap<String, Value>) -> bool {
            source_matches_with(
                REPO,
                &self.sha,
                WORKFLOW,
                &self.setup,
                &self.local,
                |endpoint| {
                    responses
                        .get(endpoint)
                        .cloned()
                        .ok_or_else(|| "fixture missing".into())
                },
            )
        }
    }

    #[test]
    fn retired_source_matches_real_local_tree_only_with_complete_remote_evidence() {
        let fixture = SourceFixture::new();
        assert!(fixture.check(&fixture.responses));
        let missing = BTreeSet::from(["missing".to_owned()]);
        let deadline = Instant::now() + Duration::from_secs(10);
        assert_eq!(
            local_source_tree_at(&fixture.sha, &missing, deadline, &fixture.root),
            Some(Vec::new())
        );
        assert!(local_source_tree_at(&"0".repeat(40), &missing, deadline, &fixture.root).is_none());
        let mut requested = HashSet::new();
        assert!(source_matches_with(
            REPO,
            &fixture.sha,
            WORKFLOW,
            &fixture.setup,
            &fixture.local,
            |endpoint| {
                assert!(
                    requested.insert(endpoint.to_owned()),
                    "duplicate remote request"
                );
                fixture
                    .responses
                    .get(endpoint)
                    .cloned()
                    .ok_or_else(|| "fixture missing".into())
            }
        ));

        for (name, field, value) in [
            ("ci.yml", "sha", json!("f".repeat(40))),
            ("ci.yml", "mode", json!("100755")),
            ("scripts", "sha", json!("f".repeat(40))),
            ("scripts", "mode", json!("120000")),
            ("setup.sh", "sha", json!("f".repeat(40))),
            ("setup.sh", "mode", json!("100755")),
            ("setup.sh", "type", json!("tree")),
        ] {
            let mut bad = fixture.responses.clone();
            let entry = bad
                .values_mut()
                .filter_map(|v| v.get_mut("tree").and_then(Value::as_array_mut))
                .flat_map(|entries| entries.iter_mut())
                .find(|entry| entry["path"] == name)
                .unwrap();
            entry[field] = value;
            assert!(!fixture.check(&bad), "{name} {field}");
        }
        // Directory inputs compare by tree ID. Only damage pages the lookup
        // actually reads, not an arbitrary descendant from the response map.
        for endpoint in requested.iter().filter(|url| url.contains("/git/trees/")) {
            let mut truncated = fixture.responses.clone();
            truncated.get_mut(endpoint).unwrap()["truncated"] = json!(true);
            assert!(!fixture.check(&truncated));

            let mut partial = fixture.responses.clone();
            partial
                .get_mut(endpoint)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove("truncated");
            assert!(!fixture.check(&partial));

            let mut duplicate = fixture.responses.clone();
            let entries = duplicate.get_mut(endpoint).unwrap()["tree"]
                .as_array_mut()
                .unwrap();
            entries.push(entries[0].clone());
            assert!(!fixture.check(&duplicate));
        }

        let mut missing = fixture.responses.clone();
        let entries = missing
            .values_mut()
            .filter_map(|v| v.get_mut("tree").and_then(Value::as_array_mut))
            .find(|entries| entries.iter().any(|entry| entry["path"] == "setup.sh"))
            .unwrap();
        entries.retain(|entry| entry["path"] != "setup.sh");
        assert!(!fixture.check(&missing));

        let mut unavailable = fixture.responses.clone();
        unavailable.retain(|key, _| !key.contains("/git/trees/"));
        assert!(!fixture.check(&unavailable));

        let mut wrong_commit = fixture.responses.clone();
        wrong_commit
            .get_mut(&format!("/repos/{REPO}/git/commits/{}", fixture.sha))
            .unwrap()["sha"] = json!("f".repeat(40));
        assert!(!fixture.check(&wrong_commit));

        assert!(!source_matches_with(
            REPO,
            &fixture.sha,
            WORKFLOW,
            &fixture.setup,
            &fixture.local[..fixture.local.len() - 1],
            |_| Err("unused".into())
        ));
        assert!(!source_matches_with(
            REPO,
            "main",
            WORKFLOW,
            &fixture.setup,
            &fixture.local,
            |_| Err("unused".into())
        ));
        assert!(!source_matches_with(
            REPO,
            &fixture.sha,
            WORKFLOW,
            &BTreeSet::from(["missing".to_owned()]),
            &fixture.local,
            |_| Err("unused".into())
        ));
    }

    fn fixtures() -> HashMap<String, Value> {
        fixtures_with_attempt(2)
    }

    fn fixtures_with_attempt(attempt: u64) -> HashMap<String, Value> {
        let base = format!("/repos/{REPO}");
        let run = json!({
            "id": 10, "workflow_id": 5, "path": WORKFLOW,
            "created_at": "2024-01-01T00:00:00Z", "event": "push",
            "repository": {"id": 1}, "head_repository": {"id": 1},
            "status": "completed", "conclusion": "success", "run_attempt": attempt,
            "head_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        });
        HashMap::from([
            (base.clone(), json!({"id": 1, "full_name": REPO})),
            (
                format!("{base}/actions/runs/99"),
                json!({
                    "id": 99, "workflow_id": 5, "path": WORKFLOW, "repository": {"id": 1}
                }),
            ),
            (
                format!("{base}/actions/workflows/5"),
                json!({"id": 5, "path": WORKFLOW}),
            ),
            (
                format!("{base}/actions/workflows/5/runs?status=completed&per_page=100&page=1"),
                json!({"total_count": 1, "workflow_runs": [run.clone()]}),
            ),
            (format!("{base}/actions/runs/10"), run),
            (
                format!(
                    "{base}/actions/runs/10/attempts/{attempt}/jobs?per_page={}&page=1",
                    jobs_per_page(attempt)
                ),
                json!({
                    "total_count": 1, "jobs": [{
                        "id": 20, "run_id": 10, "run_attempt": attempt, "name": "test (linux)",
                        "status": "completed", "conclusion": "success",
                        "steps": [{"number": 1, "name": "test", "status": "completed", "conclusion": "success"}]
                    }]
                }),
            ),
        ])
    }

    fn run(f: &HashMap<String, Value>, age: u64) -> Result<Vec<PastJob>, String> {
        run_managed(f, age, false)
    }

    fn run_managed(
        f: &HashMap<String, Value>,
        age: u64,
        managed: bool,
    ) -> Result<Vec<PastJob>, String> {
        run_scoped(f, age, &Budget::with_cap(managed, 400), None)
    }

    fn run_scoped(
        f: &HashMap<String, Value>,
        age: u64,
        budget: &Budget,
        eligible: Option<&BTreeSet<&str>>,
    ) -> Result<Vec<PastJob>, String> {
        let scope = budget.history_scope(eligible.map(|legs| Planned {
            legs,
            planner: Some("stoop plan"),
        }));
        recent_with(REPO, WORKFLOW, 99, age, NOW, scope, |path: &str| {
            budget.request(|| {
                f.get(path)
                    .cloned()
                    .ok_or_else(|| "fixture missing".to_owned())
            })
        })
    }

    fn pr_fixture() -> HashMap<String, Value> {
        let mut f = fixtures();
        run_list(&mut f)["workflow_runs"][0]["event"] = json!("pull_request");
        run_list(&mut f)["workflow_runs"][0]["actor"] = json!({"login": "fixture-user"});
        let row = run_list(&mut f)["workflow_runs"][0].clone();
        f.insert(format!("/repos/{REPO}/actions/runs/10"), row);
        f
    }

    fn run_list(f: &mut HashMap<String, Value>) -> &mut Value {
        f.get_mut(&format!(
            "/repos/{REPO}/actions/workflows/5/runs?status=completed&per_page=100&page=1"
        ))
        .unwrap()
    }

    fn jobs(f: &mut HashMap<String, Value>) -> &mut Value {
        let attempt = f[&format!("/repos/{REPO}/actions/runs/10")]["run_attempt"]
            .as_u64()
            .unwrap();
        f.get_mut(&format!(
            "/repos/{REPO}/actions/runs/10/attempts/{attempt}/jobs?per_page={}&page=1",
            jobs_per_page(attempt)
        ))
        .unwrap()
    }

    #[test]
    fn optional_job_clocks_never_decide_eligibility() {
        let mut f = fixtures();
        let baseline = run_managed(&f, 100_000, true).unwrap().remove(0);
        assert!(baseline.elapsed.is_none());
        for (end, expected) in [
            (json!("2024-01-01T00:01:02Z"), Some(62)),
            (json!("2024-01-01T00:00:00Z"), Some(0)),
            (json!("2023-12-31T23:59:59Z"), None),
            (json!("2024-01-01 00:01:02"), None),
            (Value::Null, None),
        ] {
            let job = &mut jobs(&mut f)["jobs"][0];
            job["started_at"] = json!("2024-01-01T00:00:00Z");
            job["completed_at"] = end;
            let row = run_managed(&f, 100_000, true).unwrap().remove(0);
            assert_eq!(row.elapsed, expected);
            assert!(row.success && !row.inert);
            assert_eq!(row.steps, baseline.steps);
        }
    }

    #[test]
    fn managed_pr_head_is_pending_until_checkout_receipt_binds_it() {
        let f = pr_fixture();
        assert!(run(&f, 100_000).unwrap().is_empty());
        let jobs = run_managed(&f, 100_000, true).unwrap();
        assert_eq!(jobs.len(), 1);
        assert!(jobs[0].sha.is_empty());
        assert_eq!(
            jobs[0].pr_head.as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(jobs[0].job_id, 20);
    }

    #[test]
    fn managed_pr_rejects_forks_unknown_actors_and_dependabot() {
        for (field, value) in [
            ("head_repository", json!({"id": 2})),
            ("head_repository", Value::Null),
            ("repository", Value::Null),
            ("actor", Value::Null),
            ("actor", json!({"login": ""})),
            ("actor", json!({"login": "dependabot[bot]"})),
            ("triggering_actor", Value::Null),
            ("triggering_actor", json!({"login": "Dependabot[bot]"})),
            ("event", json!("pull_request_target")),
        ] {
            let mut f = pr_fixture();
            run_list(&mut f)["workflow_runs"][0][field] = value;
            assert!(
                run_managed(&f, 100_000, true).unwrap().is_empty(),
                "{field}"
            );
        }
    }

    #[test]
    fn managed_pr_final_identity_and_head_must_stay_unchanged() {
        for (field, value) in [
            (
                "head_sha",
                json!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            ),
            ("head_repository", json!({"id": 2})),
            ("event", json!("push")),
            ("actor", json!({"login": "dependabot[bot]"})),
        ] {
            let mut f = pr_fixture();
            f.get_mut(&format!("/repos/{REPO}/actions/runs/10"))
                .unwrap()[field] = value;
            assert!(run_managed(&f, 100_000, true).is_err(), "{field}");
        }
    }

    #[test]
    fn managed_pr_ranking_skips_forks_before_eight_eligible_runs() {
        let mut f = pr_fixture();
        let mut fork = run_list(&mut f)["workflow_runs"][0].clone();
        fork["head_repository"]["id"] = json!(2);
        let template = run_list(&mut f)["workflow_runs"][0].clone();
        let job = jobs(&mut f)["jobs"][0].clone();
        let mut runs = vec![fork];
        for id in 100..109 {
            let mut row = template.clone();
            row["id"] = json!(id);
            let mut entry = job.clone();
            entry["run_id"] = json!(id);
            entry["id"] = json!(id + 1000);
            f.insert(format!("/repos/{REPO}/actions/runs/{id}"), row.clone());
            f.insert(
                format!("/repos/{REPO}/actions/runs/{id}/attempts/2/jobs?per_page=25&page=1"),
                json!({"total_count": 1, "jobs": [entry]}),
            );
            runs.push(row);
        }
        *run_list(&mut f) = json!({"total_count": runs.len(), "workflow_runs": runs});
        let result = run_managed(&f, 100_000, true).unwrap();
        assert_eq!(
            result.iter().map(|j| j.run_id).collect::<Vec<_>>(),
            (100..108).collect::<Vec<_>>()
        );
    }

    #[test]
    fn log_waves_are_bounded_ordered_and_share_the_history_ceiling() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Barrier,
        };

        let budget = Budget::with_cap(true, 8);
        budget.request(|| Ok(())).unwrap();
        budget.request_as(&budget.sources, || Ok(())).unwrap();
        let active = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let barrier = Barrier::new(4);
        let deadline = Instant::now() + Duration::from_secs(5);
        let logs = job_logs_with(
            REPO,
            &[1, 2, 3, 4, 5, 6, 7],
            (deadline, &budget),
            Instant::now,
            |endpoint| {
                let id = endpoint
                    .split('/')
                    .nth_back(1)
                    .unwrap()
                    .parse::<usize>()
                    .unwrap();
                peak.fetch_max(active.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                if id <= 4 {
                    barrier.wait();
                }
                active.fetch_sub(1, Ordering::SeqCst);
                Ok(format!("2026-01-01T00:00:00.001Z log {id}\n").into_bytes())
            },
            |_, _| (),
            |_, log, ()| log,
        );
        assert_eq!(peak.load(Ordering::SeqCst), 4);
        for (i, row) in logs[..6].iter().enumerate() {
            assert_eq!(
                row.as_ref().unwrap(),
                &format!("2026-01-01T00:00:00.001Z log {}\n", i + 1)
            );
        }
        assert_eq!(logs[6], Err(BUDGET_EXHAUSTED));
        assert_eq!(
            budget.usage(0),
            json!({"cap":8,"used":8,"history":1,"sources":1,"logs":6,"log_retries":0,"logs_unused":0})
        );

        let budget = Budget::with_cap(true, 3);
        let logs = job_logs_with(
            REPO,
            &[1, 2, 3, 4, 5],
            (deadline, &budget),
            Instant::now,
            |_| Ok(b"truncated".to_vec()),
            |_, _| panic!("invalid log offered for preparation"),
            |_, _, ()| panic!("invalid log offered for verification"),
        );
        assert!(logs[..3]
            .iter()
            .all(|r| matches!(r, Err("GitHub job log: invalid content"))));
        assert!(logs[3..].iter().all(|r| matches!(r, Err(BUDGET_EXHAUSTED))));
        assert_eq!(budget.log_calls(), 3);
    }

    #[test]
    fn timely_logs_prepare_together_and_stream_back_in_completion_order() {
        use std::sync::{Condvar, Mutex};

        let ids = [31, 9, 20, 4];
        let caller = std::thread::current().id();
        let budget = Budget::with_cap(true, 4);
        let start = Instant::now();
        let deadline = start + Duration::from_secs(1);
        // Expire the clock when all four workers are inside prepare. Only the
        // caller receiving a result can release the next worker in reverse order.
        let gate = Mutex::new((0, 3));
        let changed = Condvar::new();
        let mut received = Vec::new();
        let logs = job_logs_with(
            REPO,
            &ids,
            (deadline, &budget),
            || {
                if gate.lock().unwrap().0 == 4 {
                    deadline
                } else {
                    start
                }
            },
            |endpoint| {
                let worker = std::thread::current().id();
                Ok(format!("2026-01-01T00:00:00.001Z {endpoint} {worker:?}\n").into_bytes())
            },
            |i, log| {
                let worker = std::thread::current().id();
                assert_ne!(worker, caller);
                assert!(log.ends_with(&format!("/{}/logs {worker:?}\n", ids[i])));
                let mut state = gate.lock().unwrap();
                state.0 += 1;
                changed.notify_all();
                let (state, _) = changed
                    .wait_timeout_while(state, Duration::from_secs(2), |s| *s != (4, i))
                    .unwrap();
                assert_eq!(*state, (4, i));
                ids[i]
            },
            |i, log, id| {
                assert_eq!(std::thread::current().id(), caller);
                assert!(log.contains(&format!("/{id}/logs ")));
                received.push(i);
                if i > 0 {
                    gate.lock().unwrap().1 = i - 1;
                    changed.notify_all();
                }
                id
            },
        );
        assert_eq!(received, [3, 2, 1, 0]);
        assert_eq!(logs, ids.map(Ok));
    }

    #[test]
    fn only_a_successfully_retried_valid_log_prepares_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let now = Instant::now();
        let budget = Budget::with_cap(true, 6);
        let calls = AtomicUsize::new(0);
        let preparations = AtomicUsize::new(0);
        let logs = job_logs_with(
            REPO,
            &[1, 2, 3],
            (now + Duration::from_secs(1), &budget),
            || now,
            |endpoint| {
                if calls.fetch_add(1, Ordering::SeqCst) < 3 {
                    return Err(LOG_UNAVAILABLE.into());
                }
                if endpoint.ends_with("/1/logs") {
                    Ok(b"2026-01-01T00:00:00.001Z retry\n".to_vec())
                } else if endpoint.ends_with("/2/logs") {
                    Ok(b"truncated".to_vec())
                } else {
                    Err(LOG_UNAVAILABLE.into())
                }
            },
            |i, log| {
                assert_eq!(i, 0);
                assert!(log.ends_with("retry\n"));
                preparations.fetch_add(1, Ordering::SeqCst)
            },
            |i, _, sequence| {
                assert_eq!(i, 0);
                sequence
            },
        );
        assert_eq!(
            logs,
            [
                Ok(0),
                Err("GitHub job log: invalid content"),
                Err(LOG_UNAVAILABLE)
            ]
        );
        assert_eq!(preparations.into_inner(), 1);
        assert_eq!(calls.into_inner(), 6);
        assert_eq!(budget.usage(0)["log_retries"], 3);
    }

    #[test]
    fn log_throttle_stops_unstarted_work_and_retries_spend_the_same_cap() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let budget = Budget::with_cap(true, 10);
        let logs = job_logs_with(
            REPO,
            &[1, 2, 3, 4, 5],
            (deadline, &budget),
            Instant::now,
            |endpoint| {
                if endpoint.ends_with("/4/logs") {
                    Err("GitHub request: rate limited".into())
                } else {
                    Err("GitHub job log: service unavailable".into())
                }
            },
            |_, _| panic!("refused log offered for preparation"),
            |_, _, ()| panic!("refused log offered for verification"),
        );
        assert_eq!(logs[0], Err("GitHub job log: service unavailable"));
        assert!(logs[3..].iter().all(|r| matches!(r, Err(BUDGET_EXHAUSTED))));
        assert!(budget.exhausted());
        assert_eq!(budget.usage(0)["used"], 4);

        let budget = Budget::with_cap(true, 8);
        budget
            .history_request(deadline, || {
                Err::<(), _>("GitHub job listing: service unavailable".into())
            })
            .unwrap_err();
        let logs = job_logs_with(
            REPO,
            &[1, 2, 3, 4],
            (deadline, &budget),
            Instant::now,
            |_| Err("GitHub job log: service unavailable".into()),
            |_, _| panic!("refused log offered for preparation"),
            |_, _, ()| panic!("refused log offered for verification"),
        );
        assert!(logs
            .iter()
            .all(|l| matches!(l, Err("GitHub job log: service unavailable"))));
        assert_eq!(budget.usage(0)["log_retries"], 2);
        assert_eq!(budget.usage(0)["used"], 8);
        assert_eq!(budget.retries_left.get(), 0);
    }

    #[test]
    fn a_stalled_first_log_cannot_make_a_timely_sibling_late() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Mutex,
        };
        let start = Instant::now();
        let deadline = start + Duration::from_secs(1);
        let expired = AtomicBool::new(false);
        let (checked, release) = mpsc::channel();
        let release = Mutex::new(release);
        let budget = Budget::with_cap(true, 3);
        let logs = job_logs_with(
            REPO,
            &[1, 2, 3],
            (deadline, &budget),
            || {
                if expired.load(Ordering::SeqCst) {
                    deadline
                } else {
                    start
                }
            },
            |endpoint| {
                assert!(!expired.load(Ordering::SeqCst));
                if endpoint.ends_with("/1/logs") {
                    let rx = release.lock().unwrap();
                    let mut siblings = [0; 2];
                    for id in &mut siblings {
                        *id = rx.recv_timeout(Duration::from_secs(2)).unwrap();
                    }
                    siblings.sort_unstable();
                    assert_eq!(siblings, [1, 2]);
                    expired.store(true, Ordering::SeqCst);
                }
                Ok(b"2026-01-01T00:00:00.001Z real log\n".to_vec())
            },
            |i, _| {
                assert_ne!(i, 0, "late log offered for preparation");
                i
            },
            |i, log, prepared| {
                assert_eq!(prepared, i);
                assert!(i == 1 || i == 2);
                assert!(log.ends_with("real log\n"));
                checked.send(i).unwrap();
                log
            },
        );
        assert_eq!(logs[0], Err("budget exhausted"));
        assert!(logs[1].is_ok());
        assert!(logs[2].is_ok());
    }

    #[test]
    fn no_late_log_can_resolve_a_leg_or_launch_another_wave() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let start = Instant::now();
        let deadline = start + Duration::from_secs(1);
        let expired = AtomicBool::new(false);
        let budget = Budget::with_cap(true, 10);
        let logs = job_logs_with(
            REPO,
            &[1, 2, 3, 4, 5],
            (deadline, &budget),
            || {
                if expired.load(Ordering::SeqCst) {
                    deadline
                } else {
                    start
                }
            },
            |_| {
                expired.store(true, Ordering::SeqCst);
                Ok(b"2026-01-01T00:00:00.001Z real log\n".to_vec())
            },
            |_, _| panic!("late log offered for preparation"),
            |_, _, ()| panic!("late log offered for verification"),
        );
        assert!(logs.iter().all(|l| matches!(l, Err("budget exhausted"))));
        assert!((1..=4).contains(&budget.log_calls()));
        let logs = job_logs_with(
            REPO,
            &[6],
            (deadline, &budget),
            || deadline,
            |_| panic!("late read"),
            |_, _| panic!("late log offered for preparation"),
            |_, _, ()| panic!("late log offered for verification"),
        );
        assert_eq!(logs, [Err("budget exhausted")]);
    }

    #[test]
    fn budget_is_shared_by_history_and_log_requests() {
        let budget = Budget::new_with(true, || {
            Ok(json!({"resources":{"core":{"limit": 8,"remaining": 7}}}))
        })
        .unwrap();
        let calls = Cell::new(0);
        let f = pr_fixture();
        let scope = budget.history_scope(None);
        let result = recent_with(REPO, WORKFLOW, 99, 100_000, NOW, scope, |endpoint: &str| {
            budget.request(|| {
                calls.set(calls.get() + 1);
                f.get(endpoint)
                    .cloned()
                    .ok_or_else(|| "fixture missing".into())
            })
        });
        assert_eq!(result.unwrap_err(), BUDGET_EXHAUSTED);
        assert_eq!(calls.get(), 3);
        assert_eq!(
            job_log_with(REPO, 20, |_| budget.request(|| {
                calls.set(calls.get() + 1);
                Ok(Vec::new())
            })),
            Err(BUDGET_EXHAUSTED)
        );
        assert_eq!(calls.get(), 3);
    }

    #[test]
    fn managed_budget_reserves_half_and_stops_fetches() {
        let budget = Budget::new_with(true, || {
            Ok(json!({"resources":{"core":{"limit": 7,"remaining": 6}}}))
        })
        .unwrap();
        let calls = Cell::new(0);
        for _ in 0..2 {
            assert!(budget
                .request(|| {
                    calls.set(calls.get() + 1);
                    Ok(())
                })
                .is_ok());
        }
        assert!(budget.exhausted());
        assert_eq!(
            budget.request(|| {
                calls.set(calls.get() + 1);
                Ok(())
            }),
            Err(BUDGET_EXHAUSTED.into())
        );
        assert_eq!(calls.get(), 2);

        let budget = Budget::new_with(true, || {
            Ok(json!({"resources":{"core":{"limit": 1000,"remaining": 1000}}}))
        })
        .unwrap();
        assert_eq!(budget.remaining.get(), 400);
        assert_eq!(
            budget.request::<()>(|| Err("GitHub request: rate limited".into())),
            Err(BUDGET_EXHAUSTED.into())
        );
        assert!(budget.exhausted());
        assert_eq!(
            budget.request::<()>(|| panic!("request after rate limit")),
            Err(BUDGET_EXHAUSTED.into())
        );
        let plain =
            Budget::new_with(false, || panic!("plain mode must not fetch rate limit")).unwrap();
        assert!(!plain.exhausted());
        assert!(plain.request(|| Ok(())).is_ok());
        for malformed in [
            json!({}),
            json!({"resources":{"core":{"limit":0,"remaining":0}}}),
            json!({"resources":{"core":{"limit":10,"remaining":11}}}),
            json!({"resources":{"core":{"limit":"10","remaining":4}}}),
        ] {
            assert!(Budget::new_with(true, || Ok(malformed)).is_err());
        }
    }

    #[test]
    fn failed_history_reads_identify_the_stage_without_echoing_private_data() {
        assert_eq!(
            request_failure(
                "/repos/private/repo/actions/workflows/5/runs?status=completed",
                br#"{"status":"403","message":"API rate limit exceeded for private identity"}"#,
                ""
            ),
            "GitHub workflow history: rate limited"
        );
        assert_eq!(
            request_failure(
                "/repos/private/repo/actions/runs/9/attempts/2/jobs?page=1",
                br#"{"status":"403","message":"private diagnostic"}"#,
                ""
            ),
            "GitHub job listing: access denied"
        );
        assert_eq!(
            request_failure(
                "/repos/private/repo",
                b"<html>private diagnostic</html>",
                ""
            ),
            "GitHub repository identity: request failed"
        );
    }

    #[test]
    fn job_pages_and_logs_share_three_retries_and_charge_each_read() {
        let budget = Budget::new_with(true, || {
            Ok(json!({"resources":{"core":{"limit": 40,"remaining": 40}}}))
        })
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let page = "/repos/example/project/actions/runs/10/attempts/2/jobs?page=1";
        let log = "/repos/example/project/actions/jobs/20/logs";
        for (endpoint, body, diagnostic) in [
            (page, r#"{"status":"502"}"#, ""),
            (
                log,
                r#"{"status":503}"#,
                "gh: Service Unavailable (HTTP 503)\n",
            ),
            (
                page,
                r#"{"message":"Bad Gateway"}"#,
                "gh: Bad Gateway (HTTP 502)\n",
            ),
            (log, "", "gh: HTTP 504\n"),
        ] {
            let mut calls = 0;
            let result = budget.history_request(deadline, || {
                calls += 1;
                if calls == 1 {
                    Err(request_failure(endpoint, body.as_bytes(), diagnostic))
                } else {
                    Ok("second response")
                }
            });
            if body.is_empty() {
                assert_eq!(calls, 1);
                assert_eq!(result.unwrap_err(), "GitHub job log: service unavailable");
            } else {
                assert_eq!(calls, 2);
                assert_eq!(result.unwrap(), "second response");
            }
        }
        assert_eq!(budget.remaining.get(), 13);
    }

    #[test]
    fn repeated_gateway_failure_stops_at_one_retry_or_the_request_reserve() {
        let deadline = Instant::now() + Duration::from_secs(10);
        for (remaining, expected_calls) in [(6, 1), (10, 2)] {
            let budget = Budget::new_with(true, || {
                Ok(json!({"resources":{"core":{"limit":10,"remaining":remaining}}}))
            })
            .unwrap();
            let mut calls = 0;
            let result = job_log_with(REPO, 20, |endpoint| {
                budget.history_request(deadline, || {
                    calls += 1;
                    Err(request_failure(endpoint, br#"{"status":500}"#, ""))
                })
            });
            assert_eq!(result, Err("GitHub job log: service unavailable"));
            assert_eq!(calls, expected_calls);
        }
    }

    #[test]
    fn unknown_permanent_and_invalid_responses_are_never_retried() {
        let page = "/repos/example/project/actions/runs/10/attempts/2/jobs?page=1";
        let log = "/repos/example/project/actions/jobs/20/logs";
        let deadline = Instant::now() + Duration::from_secs(10);
        for error in [
            request_failure(page, br#"{"status":404}"#, "gh: Bad Gateway (HTTP 502)"),
            request_failure(log, br#"{"status":"410"}"#, ""),
            request_failure(page, br#"{"status":403}"#, ""),
            request_failure(log, br#"{"status":"401"}"#, ""),
            request_failure(page, br#"{"status":"429"}"#, ""),
            request_failure(log, br#"{"status":"502"}"#, "gh: Not Found (HTTP 404)"),
            request_failure(page, br#"{"message":"rate limit","status":503}"#, ""),
            request_failure(log, br#"{"status":"0502"}"#, "gh: HTTP 502"),
            request_failure(page, br#"{"status":501}"#, ""),
            request_failure(page, b"", "unknown error HTTP 502"),
            request_failure(log, b"", "gh: Bad Gateway (HTTP 502) extra"),
            request_failure(page, b"", "gh: Not Found (HTTP 404)\ngh: HTTP 502\n"),
            request_failure(log, br#"{"message":"gh: HTTP 502"}"#, ""),
            request_failure(page, br#"{"status":"502""#, "gh: HTTP 502"),
            request_failure(
                "/repos/example/project/actions/runs/10",
                b"",
                "gh: HTTP 502",
            ),
            request_failure("/repos/example/logs", b"", "gh: HTTP 502"),
            "GitHub request timed out".into(),
            "GitHub response exceeds limit".into(),
            "Invalid GitHub response".into(),
            "Incomplete GitHub jobs".into(),
        ] {
            let budget = Budget::new_with(true, || {
                Ok(json!({"resources":{"core":{"limit":10,"remaining":10}}}))
            })
            .unwrap();
            let mut calls = 0;
            let result = budget.history_request::<()>(deadline, || {
                calls += 1;
                Err(error.clone())
            });
            assert!(result.is_err());
            assert_eq!(calls, 1, "{error}");
        }
    }

    #[test]
    fn retries_respect_the_original_deadline_and_still_validate_log_content() {
        let budget = Budget::new_with(false, || unreachable!()).unwrap();
        let now = Instant::now();
        let mut calls = 0;
        let result = job_log_with(REPO, 20, |endpoint| {
            budget.history_request(now, || {
                calls += 1;
                Err(request_failure(endpoint, b"", "gh: HTTP 502"))
            })
        });
        assert_eq!(result, Err("GitHub job log: service unavailable"));
        assert_eq!(calls, 1);

        let result = job_log_with(REPO, 20, |endpoint| {
            budget.history_request(now + Duration::from_secs(10), || {
                calls += 1;
                if calls == 2 {
                    Err(request_failure(endpoint, b"", "gh: HTTP 502"))
                } else {
                    Ok(b"<html>failure</html>".to_vec())
                }
            })
        });
        assert_eq!(result, Err("GitHub job log: invalid content"));
        assert_eq!(calls, 3);
    }

    fn page_path(page: usize) -> String {
        format!("/repos/{REPO}/actions/runs/10/attempts/1/jobs?per_page=50&page={page}")
    }

    fn paged_fixture(sizes: &[usize]) -> HashMap<String, Value> {
        let mut f = fixtures_with_attempt(1);
        let job = jobs(&mut f)["jobs"][0].take();
        let total: usize = sizes.iter().sum();
        let mut id = 0;
        for (i, &size) in sizes.iter().enumerate() {
            let rows: Vec<_> = (0..size)
                .map(|_| {
                    id += 1;
                    let mut row = job.clone();
                    row["id"] = json!(id);
                    row
                })
                .collect();
            f.insert(page_path(i + 1), json!({"total_count":total,"jobs":rows}));
        }
        f
    }

    struct TracedPages<'a> {
        responses: HashMap<String, Value>,
        calls: &'a mut Vec<Vec<String>>,
        omit_last: bool,
    }

    impl Pages for TracedPages<'_> {
        fn one(&mut self, endpoint: &str) -> Result<Value, String> {
            self.calls.push(vec![endpoint.to_owned()]);
            self.responses.remove(endpoint).ok_or("missing page".into())
        }

        fn many(&mut self, endpoints: &[String]) -> Vec<Result<Value, String>> {
            assert!(endpoints.len() > 1);
            self.calls.push(endpoints.to_vec());
            let mut responses: Vec<_> = endpoints
                .iter()
                .map(|path| self.responses.remove(path).ok_or("missing page".into()))
                .collect();
            if self.omit_last {
                responses.pop();
            }
            responses
        }
    }

    #[test]
    fn managed_batches_only_required_pages_then_rechecks_the_run() {
        let wave = || vec![page_path(2), page_path(3), page_path(4)];
        for (sizes, managed, tail) in [
            (&[50, 50, 50, 10][..], true, vec![wave()]),
            (&[50, 49, 50, 10, 1], true, vec![wave(), vec![page_path(5)]]),
            (&[50], true, vec![]),
            (
                &[50, 50, 50, 10],
                false,
                (2..=4).map(|p| vec![page_path(p)]).collect(),
            ),
        ] {
            let responses = paged_fixture(sizes);
            let mut calls = Vec::new();
            let reader = TracedPages {
                responses,
                calls: &mut calls,
                omit_last: false,
            };
            let budget = Budget::with_cap(managed, 400);
            let scope = budget.history_scope(None);
            let rows = recent_with(REPO, WORKFLOW, 99, 100_000, NOW, scope, reader).unwrap();
            let mut expected = vec![vec![page_path(1)]];
            expected.extend(tail);
            expected.push(vec![format!("/repos/{REPO}/actions/runs/10")]);
            assert_eq!(&calls[4..], expected);
            assert_eq!(rows.len(), sizes.iter().sum::<usize>());
            for (i, row) in rows.iter().enumerate() {
                assert_eq!((row.job_id, row.run_id, row.attempt), (i as u64 + 1, 10, 1));
                assert!(row.success);
            }
        }
    }

    #[test]
    fn an_earlier_bad_page_wins_and_a_missing_wave_result_never_falls_back() {
        for bad_page in [Some(1), Some(2), None] {
            let mut responses = paged_fixture(&[50, 50, 50, 10]);
            if let Some(page) = bad_page {
                responses.get_mut(&page_path(page)).unwrap()["jobs"][0]["run_attempt"] = json!(2);
                responses.remove(&page_path(3));
            }
            let mut calls = Vec::new();
            let reader = TracedPages {
                responses,
                calls: &mut calls,
                omit_last: bad_page.is_none(),
            };
            let budget = Budget::with_cap(true, 400);
            let scope = budget.history_scope(None);
            let error = recent_with(REPO, WORKFLOW, 99, 100_000, NOW, scope, reader).unwrap_err();
            if bad_page.is_some() {
                assert_eq!(error, "Inconsistent GitHub job");
            } else {
                assert_eq!(error, "Incomplete GitHub jobs");
            }
            assert_eq!(calls.len(), if bad_page == Some(1) { 5 } else { 6 });
        }
    }

    #[test]
    fn history_waves_overlap_four_reads_and_never_dispatch_past_the_cap() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Barrier,
        };
        let now = Instant::now();
        let budget = Budget::with_cap(true, 5);
        let endpoints = ["2", "3", "4", "5", "6", "7"].map(str::to_owned);
        let first = Barrier::new(4);
        let finished = AtomicUsize::new(0);
        let pages = history_pages_with(
            &endpoints,
            now + Duration::from_secs(1),
            &budget,
            || now,
            |page| {
                match page {
                    "2" | "3" | "4" | "5" => {
                        first.wait();
                    }
                    "6" => assert_eq!(finished.load(Ordering::SeqCst), 4),
                    _ => panic!("read beyond cap"),
                }
                finished.fetch_add(1, Ordering::SeqCst);
                Ok(json!(page))
            },
        );
        for (i, result) in pages[..5].iter().enumerate() {
            assert_eq!(result, &Ok(json!(endpoints[i])));
        }
        assert_eq!(pages[5], Err(BUDGET_EXHAUSTED.into()));
        assert_eq!(budget.usage(0)["history"], 5);
        assert!(budget.exhausted());
    }

    #[test]
    fn page_throttle_and_deadline_stop_new_calls_and_preserve_error_order() {
        let now = Instant::now();
        let deadline = now + Duration::from_secs(1);
        let budget = Budget::with_cap(true, 10);
        let endpoints = ["2", "3", "4", "5", "6"].map(str::to_owned);
        let pages = history_pages_with(
            &endpoints,
            deadline,
            &budget,
            || now,
            |page| match page {
                "2" => Err(PAGE_UNAVAILABLE.into()),
                "3" => Err("GitHub request: rate limited".into()),
                "4" | "5" => Ok(json!(page)),
                _ => panic!("read after throttle"),
            },
        );
        assert_eq!(pages[0], Err(PAGE_UNAVAILABLE.into()));
        assert_eq!(pages[1], Err(BUDGET_EXHAUSTED.into()));
        assert_eq!(pages[2], Ok(json!("4")));
        assert_eq!(pages[4], Err(BUDGET_EXHAUSTED.into()));
        assert_eq!(budget.usage(0)["history"], 4);
        assert_eq!(budget.retries_left.get(), MAX_JOB_RETRIES);
        assert!(budget.exhausted());

        let budget = Budget::with_cap(true, 10);
        let pages = history_pages_with(
            &endpoints,
            deadline,
            &budget,
            || deadline,
            |_| panic!("expired read"),
        );
        assert_eq!(pages, vec![Err("GitHub request timed out".into()); 5]);
        assert_eq!(budget.remaining(), 10);
    }

    #[test]
    fn page_retries_use_the_shared_log_allowance_in_request_order() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let now = Instant::now();
        let deadline = now + Duration::from_secs(1);
        let budget = Budget::with_cap(true, 10);
        let logs = job_logs_with(
            REPO,
            &[1],
            (deadline, &budget),
            || now,
            |_| Err(LOG_UNAVAILABLE.into()),
            |_, _| panic!("refused log offered for preparation"),
            |_, _, ()| panic!("refused log"),
        );
        assert_eq!(logs, [Err(LOG_UNAVAILABLE)]);
        let endpoints = ["2", "3", "4"].map(str::to_owned);
        let calls = [0; 3].map(AtomicUsize::new);
        let pages = history_pages_with(
            &endpoints,
            deadline,
            &budget,
            || now,
            |page| {
                let i = page.parse::<usize>().unwrap() - 2;
                if calls[i].fetch_add(1, Ordering::SeqCst) == 1 && i == 0 {
                    Ok(json!(page))
                } else {
                    Err(PAGE_UNAVAILABLE.into())
                }
            },
        );
        assert_eq!(calls.map(AtomicUsize::into_inner), [2, 2, 1]);
        assert_eq!(
            pages,
            [
                Ok(json!("2")),
                Err(PAGE_UNAVAILABLE.into()),
                Err(PAGE_UNAVAILABLE.into())
            ]
        );
        assert_eq!(budget.retries_left.get(), 0);
        assert_eq!(budget.usage(0)["history"], 5);
        assert_eq!(budget.usage(0)["used"], 7);
    }

    #[test]
    fn retrieves_jobs_beyond_the_first_page_without_truncation() {
        let mut f = fixtures();
        let make_job = |id: u64| {
            json!({
                "id": id, "run_id": 10, "run_attempt": 2,
                "name": format!("check {id}"), "status": "completed", "conclusion": "success",
                "steps": [{"number": 1, "name": "test", "status": "completed", "conclusion": "success"}]
            })
        };
        let path =
            |page| format!("/repos/{REPO}/actions/runs/10/attempts/2/jobs?per_page=25&page={page}");
        for count in [51, 166, 194, 500] {
            for (index, chunk) in (1..=count).collect::<Vec<_>>().chunks(25).enumerate() {
                f.insert(
                    path(index + 1),
                    json!({"total_count": count, "jobs": chunk.iter().copied().map(make_job).collect::<Vec<_>>()}),
                );
            }
            for managed in [false, true] {
                let all = run_managed(&f, 100_000, managed).unwrap();
                assert_eq!(all.len() as u64, count);
                assert_eq!(all.last().unwrap().job_id, count);
            }
        }
        f.remove(&path(10));
        assert!(run(&f, 100_000).is_err());
        jobs(&mut f)["total_count"] = json!(501);
        assert_eq!(run(&f, 100_000).unwrap_err(), "Incomplete GitHub jobs");
        *jobs(&mut f) =
            json!({"total_count": 51, "jobs": (1..=51).map(make_job).collect::<Vec<_>>()});
        assert_eq!(run(&f, 100_000).unwrap_err(), "Invalid GitHub jobs");
    }

    #[test]
    fn successful_exact_attempt_is_returned() {
        let result = run(&fixtures(), 100_000).unwrap();
        assert_eq!(result.len(), 1);
        let job = &result[0];
        assert!(job.success);
        assert_eq!((job.run_id, job.attempt, job.job_id), (10, 2, 20));
        assert_eq!(job.name, "test (linux)");
        assert_eq!(job.sha, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(job.steps, ["test"]);
        assert_eq!(
            job.url,
            "https://github.com/example/project/actions/runs/10/job/20"
        );
    }

    #[test]
    fn repository_workflow_attempt_and_checkout_must_match() {
        let mut f = fixtures();
        f.get_mut(&format!("/repos/{REPO}")).unwrap()["full_name"] = json!("other/project");
        assert!(run(&f, 100_000).is_err());

        let mut f = fixtures();
        f.get_mut(&format!("/repos/{REPO}/actions/runs/99"))
            .unwrap()["path"] = json!(".github/workflows/other.yml");
        assert!(run(&f, 100_000).is_err());

        let mut f = fixtures();
        jobs(&mut f)["jobs"][0]["run_attempt"] = json!(1);
        assert!(run(&f, 100_000).is_err());

        let mut f = fixtures();
        run_list(&mut f)["workflow_runs"][0]["head_repository"]["id"] = json!(2);
        assert!(run(&f, 100_000).is_err());

        let mut f = fixtures();
        run_list(&mut f)["workflow_runs"][0]["event"] = json!("pull_request");
        assert!(run(&f, 100_000).unwrap().is_empty());
    }

    #[test]
    fn jobs_and_final_run_must_keep_the_listed_identity() {
        for event in ["push", "merge_group", "pull_request"] {
            let mut f = pr_fixture();
            run_list(&mut f)["workflow_runs"][0]["event"] = json!(event);
            let key = format!("/repos/{REPO}/actions/runs/10");
            f.get_mut(&key).unwrap()["event"] = json!(event);
            jobs(&mut f)["jobs"][0]["head_sha"] = json!("a".repeat(40));
            assert!(run_managed(&f, 100_000, true).unwrap()[0].success);

            let mut incomplete = f.clone();
            run_list(&mut incomplete)["workflow_runs"][0]["status"] = json!("in_progress");
            assert_eq!(
                run_managed(&incomplete, 100_000, true).unwrap_err(),
                "Inconsistent GitHub run",
                "{event} listing"
            );

            for (field, value) in [
                ("run_id", json!(11)),
                ("run_attempt", json!(3)),
                ("head_sha", json!("b".repeat(40))),
                ("head_sha", Value::Null),
            ] {
                let mut changed = f.clone();
                jobs(&mut changed)["jobs"][0][field] = value;
                assert!(
                    run_managed(&changed, 100_000, true).is_err(),
                    "{event} {field}"
                );
            }
            for (field, value) in [
                ("id", json!(11)),
                ("run_attempt", json!(3)),
                ("status", json!("in_progress")),
                ("head_sha", json!("b".repeat(40))),
                (
                    "event",
                    json!(if event == "push" {
                        "merge_group"
                    } else {
                        "push"
                    }),
                ),
                ("created_at", json!("2024-01-01T00:00:01Z")),
            ] {
                let mut changed = f.clone();
                changed.get_mut(&key).unwrap()[field] = value;
                assert!(
                    run_managed(&changed, 100_000, true).is_err(),
                    "{event} {field}"
                );
            }
        }
    }

    #[test]
    fn incomplete_stale_future_and_rerun_evidence_fails_wide() {
        assert!(run(&fixtures(), 10).unwrap().is_empty());

        let mut f = fixtures();
        run_list(&mut f)["workflow_runs"][0]["created_at"] = json!("2024-01-03T00:00:00Z");
        assert!(run(&f, 200_000).is_err());

        let mut f = fixtures();
        jobs(&mut f)["total_count"] = json!(2);
        assert!(run(&f, 100_000).is_err());

        let mut f = fixtures();
        run_list(&mut f)["total_count"] = json!(2);
        assert!(run(&f, 100_000).is_err());

        let mut f = fixtures();
        f.get_mut(&format!("/repos/{REPO}/actions/runs/10"))
            .unwrap()["run_attempt"] = json!(3);
        assert!(run(&f, 100_000).is_err());
    }

    #[test]
    fn job_success_is_independent_of_workflow_conclusion() {
        let mut f = fixtures();
        jobs(&mut f)["jobs"][0]["conclusion"] = json!("failure");
        assert!(!run(&f, 100_000).unwrap()[0].success);

        let mut f = fixtures();
        jobs(&mut f)["jobs"][0]["steps"][0]["conclusion"] = json!(null);
        assert!(!run(&f, 100_000).unwrap()[0].success);

        let mut f = fixtures();
        jobs(&mut f)["jobs"][0]["steps"] = json!([]);
        assert!(!run(&f, 100_000).unwrap()[0].success);

        let mut f = fixtures();
        run_list(&mut f)["workflow_runs"][0]["conclusion"] = json!("failure");
        f.get_mut(&format!("/repos/{REPO}/actions/runs/10"))
            .unwrap()["conclusion"] = json!("failure");
        assert!(run(&f, 100_000).unwrap()[0].success);
    }

    #[test]
    fn only_confirmed_unassigned_cancelled_jobs_are_inert() {
        let mut f = fixtures_with_attempt(1);
        jobs(&mut f)["jobs"][0]["conclusion"] = json!("cancelled");
        jobs(&mut f)["jobs"][0]["steps"] = json!([]);
        jobs(&mut f)["jobs"][0]["runner_id"] = Value::Null;
        assert!(run(&f, 100_000).unwrap()[0].inert);
        jobs(&mut f)["jobs"][0]["runner_id"] = json!(123);
        assert!(!run(&f, 100_000).unwrap()[0].inert);
        jobs(&mut f)["jobs"][0]
            .as_object_mut()
            .unwrap()
            .remove("runner_id");
        assert!(!run(&f, 100_000).unwrap()[0].inert);
        jobs(&mut f)["jobs"][0]["runner_id"] = Value::Null;
        jobs(&mut f)["jobs"][0]["conclusion"] = json!("failure");
        assert!(!run(&f, 100_000).unwrap()[0].inert);
    }

    fn unstarted_job() -> Value {
        json!({
            "id": 20, "run_id": 10, "run_attempt": 1, "name": "test (linux)",
            "status": "completed", "conclusion": "cancelled", "steps": [],
            "runner_id": 0, "runner_group_id": 0, "runner_name": "", "runner_group_name": ""
        })
    }

    #[test]
    fn zero_runner_id_needs_explicit_unassigned_metadata_and_no_steps() {
        let mut f = fixtures_with_attempt(1);
        jobs(&mut f)["jobs"][0] = unstarted_job();
        assert!(run(&f, 100_000).unwrap()[0].inert);
        for field in ["runner_name", "runner_group_name", "runner_group_id"] {
            let mut changed = f.clone();
            jobs(&mut changed)["jobs"][0][field] = Value::Null;
            assert!(run(&changed, 100_000).unwrap()[0].inert, "{field}");
            jobs(&mut changed)["jobs"][0]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(!run(&changed, 100_000).unwrap()[0].inert, "{field}");
        }
        for (field, value) in [
            ("runner_id", json!("0")),
            ("runner_id", json!(0.0)),
            ("runner_id", json!(42)),
            ("runner_group_id", json!("0")),
            ("runner_group_id", json!(13)),
            ("runner_name", json!("host")),
            ("runner_name", json!(" ")),
            ("runner_group_name", json!("group")),
            ("runner_group_name", json!(false)),
            ("status", json!("in_progress")),
            ("conclusion", json!("failure")),
            (
                "steps",
                json!([{"number":1,"name":"setup","status":"completed","conclusion":"success"}]),
            ),
        ] {
            let mut changed = f.clone();
            jobs(&mut changed)["jobs"][0][field] = value;
            assert!(!run(&changed, 100_000).unwrap()[0].inert, "{field}");
            if field != "runner_id" {
                jobs(&mut changed)["jobs"][0]["runner_id"] = Value::Null;
                assert!(!run(&changed, 100_000).unwrap()[0].inert, "{field}");
            }
        }
    }

    fn cancelled_prefix(count: u64, attempt: u64) -> HashMap<String, Value> {
        let mut f = fixtures();
        let producer = run_list(&mut f)["workflow_runs"][0].clone();
        let mut runs = Vec::new();
        for id in 11..11 + count {
            let mut row = producer.clone();
            row["id"] = json!(id);
            row["conclusion"] = json!("cancelled");
            row["run_attempt"] = json!(attempt);
            let mut job = unstarted_job();
            job["id"] = json!(100 + id);
            job["run_id"] = json!(id);
            job["run_attempt"] = json!(attempt);
            f.insert(format!("/repos/{REPO}/actions/runs/{id}"), row.clone());
            f.insert(
                format!(
                    "/repos/{REPO}/actions/runs/{id}/attempts/{attempt}/jobs?per_page={}&page=1",
                    jobs_per_page(attempt)
                ),
                json!({"total_count":1,"jobs":[job]}),
            );
            runs.push(row);
        }
        runs.push(producer);
        *run_list(&mut f) = json!({"total_count":runs.len(),"workflow_runs":runs});
        f
    }

    #[test]
    fn a_cancelled_rerun_cannot_hide_an_earlier_failure_behind_an_older_pass() {
        for attempt in [2, 3] {
            let f = cancelled_prefix(1, attempt);
            let path =
                format!("/repos/{REPO}/actions/runs/11/attempts/{attempt}/jobs?per_page=25&page=1");
            for runner_id in [Value::Null, json!(0)] {
                let mut changed = f.clone();
                changed.get_mut(&path).unwrap()["jobs"][0]["runner_id"] = runner_id;
                let rows = run_managed(&changed, 100_000, true).unwrap();
                assert_eq!(rows.len(), 1);
                assert_eq!((rows[0].run_id, rows[0].attempt), (11, attempt));
                assert!(!rows[0].inert && !rows[0].success);
            }

            // The attempt may omit the failed job entirely or list only a
            // different job. Its successful sibling is still usable on its own.
            let mut omitted = f.clone();
            omitted.insert(path.clone(), json!({"total_count":0,"jobs":[]}));
            assert!(run_managed(&omitted, 100_000, true).unwrap().is_empty());
            let sibling = json!({
                "id": 201, "run_id": 11, "run_attempt": attempt, "name": "other",
                "status": "completed", "conclusion": "success",
                "steps": [{"number":1,"name":"test","status":"completed","conclusion":"success"}]
            });
            omitted.insert(path.clone(), json!({"total_count":1,"jobs":[sibling]}));
            let rows = run_managed(&omitted, 100_000, true).unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].name, "other");
            assert!(rows[0].success);
            let eligible = BTreeSet::from(["test (linux)"]);
            let budget = Budget::with_cap(true, 400);
            let scoped = run_scoped(&omitted, 100_000, &budget, Some(&eligible)).unwrap();
            assert_eq!(scoped.len(), 1);
            assert_eq!((scoped[0].run_id, scoped[0].attempt), (11, attempt));
            assert!(scoped[0].success);

            let mut missing_steps = f.clone();
            missing_steps.get_mut(&path).unwrap()["jobs"][0]
                .as_object_mut()
                .unwrap()
                .remove("steps");
            assert_eq!(
                run_managed(&missing_steps, 100_000, true).unwrap_err(),
                "Incomplete GitHub steps"
            );

            // The run conclusion alone can also miss a cancelled job.
            let mut failed = f;
            run_list(&mut failed)["workflow_runs"][0]["conclusion"] = json!("failure");
            failed
                .get_mut(&format!("/repos/{REPO}/actions/runs/11"))
                .unwrap()["conclusion"] = json!("failure");
            let rows = run_managed(&failed, 100_000, true).unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].run_id, 11);
            assert!(!rows[0].inert);
        }
    }

    #[test]
    fn cancelled_reruns_still_require_complete_history_and_a_stable_attempt() {
        let mut f = cancelled_prefix(1, 2);
        run_list(&mut f)["total_count"] = json!(3);
        assert_eq!(run(&f, 100_000).unwrap_err(), "Incomplete GitHub runs");
        run_list(&mut f)["total_count"] = json!(2);
        f.get_mut(&format!("/repos/{REPO}/actions/runs/11"))
            .unwrap()["run_attempt"] = json!(3);
        assert_eq!(
            run(&f, 100_000).unwrap_err(),
            "GitHub run changed during lookup"
        );
    }

    #[test]
    fn idle_runs_use_at_most_eight_extra_slots() {
        for count in [8, 15, 16] {
            let f = cancelled_prefix(count, 1);
            let result = run_managed(&f, 100_000, true).unwrap();
            assert_eq!(result.iter().filter(|j| j.inert).count() as u64, count);
            assert_eq!(
                result.iter().any(|j| j.run_id == 10 && j.success),
                count < 16
            );
        }
        let mut f = cancelled_prefix(8, 1);
        for id in 11..19 {
            let path =
                format!("/repos/{REPO}/actions/runs/{id}/attempts/1/jobs?per_page=50&page=1");
            f.get_mut(&path).unwrap()["jobs"][0]["conclusion"] = json!("skipped");
        }
        let result = run_managed(&f, 100_000, true).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].run_id, 10);
    }

    fn setup_prefix(count: u64) -> HashMap<String, Value> {
        let mut f = cancelled_prefix(count, 1);
        for id in 11..11 + count {
            let path =
                format!("/repos/{REPO}/actions/runs/{id}/attempts/1/jobs?per_page=50&page=1");
            let page = f.get_mut(&path).unwrap();
            page["total_count"] = json!(2);
            page["jobs"].as_array_mut().unwrap().push(json!({
                "id":200+id,"run_id":id,"run_attempt":1,"name":"setup",
                "status":"completed","conclusion":"cancelled","runner_id":9,
                "steps":[{"number":1,"name":"checkout","status":"completed","conclusion":"success"}]
            }));
        }
        f
    }

    #[test]
    fn a_started_job_in_a_cancelled_run_counts_even_when_its_name_differs() {
        let f = setup_prefix(8);
        let result = run_managed(&f, 100_000, true).unwrap();
        assert_eq!(result.len(), 16);
        assert_eq!(result.iter().filter(|job| job.inert).count(), 8);
        assert_eq!(result.iter().filter(|job| job.name == "setup").count(), 8);
        assert!(result.iter().all(|job| job.run_id != 10));
    }

    #[test]
    fn only_managed_plans_with_named_legs_can_discount_started_setup_jobs() {
        let f = setup_prefix(8);
        let eligible = BTreeSet::from(["test (linux)"]);
        let budget = Budget::with_cap(true, 400);
        let rows = run_scoped(&f, 100_000, &budget, Some(&eligible)).unwrap();
        assert_eq!(rows.len(), 17);
        for pair in rows[..16].as_chunks::<2>().0 {
            assert!(pair[0].inert);
            assert_eq!(pair[1].name, "setup");
            assert!(!pair[1].inert && !pair[1].success);
        }
        assert_eq!((rows[16].run_id, rows[16].success), (10, true));

        for (managed, names) in [
            (false, eligible),
            (true, BTreeSet::new()),
            (true, BTreeSet::from(["test (linux)", "setup"])),
        ] {
            let budget = Budget::with_cap(managed, 400);
            let rows = run_scoped(&f, 100_000, &budget, Some(&names)).unwrap();
            assert_eq!(rows.len(), 16);
            assert!(rows.iter().all(|job| job.run_id != 10));
        }
    }

    #[test]
    fn a_started_planned_leg_on_a_later_page_spends_the_slot() {
        let mut f = setup_prefix(8);
        for id in 11..19 {
            let path =
                format!("/repos/{REPO}/actions/runs/{id}/attempts/1/jobs?per_page=50&page=1");
            f.get_mut(&path).unwrap()["total_count"] = json!(3);
            let mut started = unstarted_job();
            started["id"] = json!(300 + id);
            started["run_id"] = json!(id);
            started["name"] = json!("test (mac)");
            started["runner_id"] = json!(42);
            f.insert(
                path.replace("page=1", "page=2"),
                json!({"total_count":3,"jobs":[started]}),
            );
        }
        let eligible = BTreeSet::from(["test (linux)", "test (mac)"]);
        let budget = Budget::with_cap(true, 400);
        let rows = run_scoped(&f, 100_000, &budget, Some(&eligible)).unwrap();
        assert_eq!(rows.len(), 24);
        assert!(rows.iter().all(|row| row.run_id != 10));
        for run in rows.as_chunks::<3>().0 {
            assert_eq!(run[2].name, "test (mac)");
            assert!(!run[2].inert && !run[2].success);
        }
    }

    #[test]
    fn only_skipped_planned_legs_without_steps_are_idle() {
        for (steps, reaches_source) in [
            (json!([]), true),
            (Value::Null, false),
            (json!({}), false),
            (json!([{"number":1}]), false),
        ] {
            let mut f = setup_prefix(8);
            for id in 11..19 {
                let path =
                    format!("/repos/{REPO}/actions/runs/{id}/attempts/1/jobs?per_page=50&page=1");
                let skipped = &mut f.get_mut(&path).unwrap()["jobs"][0];
                skipped["conclusion"] = json!("skipped");
                skipped["steps"] = steps.clone();
            }
            let eligible = BTreeSet::from(["test (linux)"]);
            let budget = Budget::with_cap(true, 400);
            let rows = run_scoped(&f, 100_000, &budget, Some(&eligible)).unwrap();
            assert_eq!(rows.iter().any(|r| r.run_id == 10), reaches_source);
            assert!(rows.iter().all(|r| r.name == "setup" || r.run_id == 10));
        }
    }

    #[test]
    fn control_runs_cannot_spend_the_last_usable_log_request() {
        let mut f = setup_prefix(8);
        run_list(&mut f)["workflow_runs"]
            .as_array_mut()
            .unwrap()
            .rotate_right(1);
        let eligible = BTreeSet::from(["test (linux)"]);
        let budget = Budget::with_cap(true, 21);
        let rows = run_scoped(&f, 100_000, &budget, Some(&eligible)).unwrap();
        assert!(rows[0].success && rows[0].run_id == 10);
        assert_eq!(budget.remaining(), 1);
        assert!(budget.charge(&budget.logs).is_ok());
    }

    #[test]
    fn scoped_idle_slots_use_the_post_identity_history_budget_and_stop_at_sixteen() {
        let eligible = BTreeSet::from(["test (linux)"]);
        // The 16th run is a rerun. After 34 requests it needs room for
        // 20 pages, a final identity read and three possible retries.
        for (count, cap, reaches_source, reads) in [
            (15, 40, false, 20),
            (15, 115, false, 34),
            (15, 116, true, 36),
            (16, 400, false, 36),
        ] {
            let budget = Budget::with_cap(true, cap);
            let rows = run_scoped(&setup_prefix(count), 100_000, &budget, Some(&eligible)).unwrap();
            assert_eq!(rows.iter().any(|r| r.run_id == 10), reaches_source);
            assert_eq!(budget.history.get(), reads);
        }
        let budget = Budget::with_cap(true, 40);
        let rows = run_scoped(&cancelled_prefix(15, 1), 100_000, &budget, Some(&eligible)).unwrap();
        assert!(rows.iter().any(|r| r.run_id == 10 && r.success));
    }

    #[test]
    fn logs_must_be_fetched_and_have_timestamped_content() {
        assert_eq!(
            job_log_with(REPO, 20, |_| Err("private diagnostic".into())),
            Err("GitHub job log: request failed")
        );
        for bytes in [
            b"".as_slice(),
            b"<html>not found</html>",
            br#"{"message":"Not Found"}"#,
            b"not a real log",
        ] {
            assert_eq!(
                job_log_with(REPO, 20, |_| Ok(bytes.to_vec())),
                Err("GitHub job log: invalid content")
            );
        }
        for (input, output) in [
            (
                "GitHub job log: rate limited",
                "GitHub job log: rate limited",
            ),
            (
                "GitHub job log: authentication failed",
                "GitHub job log: authentication failed",
            ),
            (
                "GitHub job log: access denied",
                "GitHub job log: access denied",
            ),
            ("GitHub job log: not found", "GitHub job log: not found"),
            ("GitHub job log: gone", "GitHub job log: gone"),
            (
                "GitHub job log: service unavailable",
                "GitHub job log: service unavailable",
            ),
            ("GitHub request timed out", "GitHub job log: timed out"),
            ("GitHub response exceeds limit", "GitHub job log: too large"),
            (
                "could not start GitHub CLI",
                "GitHub job log: GitHub CLI unavailable",
            ),
        ] {
            assert_eq!(job_log_with(REPO, 20, |_| Err(input.into())), Err(output));
        }
        assert_eq!(
            job_log_with(REPO, 20, |path| {
                assert_eq!(path, "/repos/example/project/actions/jobs/20/logs");
                Ok(b"2024-01-01T00:00:00.0000000Z step started\n".to_vec())
            })
            .as_deref(),
            Ok("2024-01-01T00:00:00.0000000Z step started\n")
        );
        assert!(job_log_with("example/project/else", 20, |_| panic!(
            "invalid repo must not fetch"
        ))
        .is_err());
        assert!(job_log_with(REPO, 0, |_| panic!("invalid id must not fetch")).is_err());
    }

    #[test]
    fn skipped_jobs_are_omitted_and_optional_skipped_steps_are_allowed() {
        let mut f = fixtures();
        jobs(&mut f)["jobs"][0]["conclusion"] = json!("skipped");
        jobs(&mut f)["jobs"][0]
            .as_object_mut()
            .unwrap()
            .remove("steps");
        assert!(run(&f, 100_000).unwrap().is_empty());

        let mut f = fixtures();
        jobs(&mut f)["jobs"][0]["steps"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "number": 2, "name": "optional", "status": "completed", "conclusion": "skipped"
            }));
        let result = run(&f, 100_000).unwrap();
        assert!(result[0].success);
        assert_eq!(result[0].steps, ["test"]);
    }

    #[test]
    fn skipped_matrix_placeholders_do_not_hide_a_completed_job() {
        let mut f = fixtures();
        let page = jobs(&mut f);
        let mut placeholder = page["jobs"][0].clone();
        placeholder["name"] = json!("matrix.check.name");
        placeholder["conclusion"] = json!("skipped");
        for id in [21, 22] {
            placeholder["id"] = json!(id);
            page["jobs"]
                .as_array_mut()
                .unwrap()
                .push(placeholder.clone());
        }
        page["total_count"] = json!(3);
        let recorded = run(&f, 100_000).unwrap();
        assert_eq!(recorded.len(), 1);
        assert!(recorded[0].success);

        // Keep both rows for the planner to reject only the affected name.
        let page = jobs(&mut f);
        for index in [1, 2] {
            page["jobs"][index]["conclusion"] = json!("cancelled");
            page["jobs"][index]["steps"] = json!([]);
        }
        let recorded = run(&f, 100_000).unwrap();
        assert!(recorded[0].success);
        assert_eq!(recorded[1].name, recorded[2].name);
        assert!(!recorded[1].success && !recorded[2].success);
    }

    #[test]
    fn managed_push_reaches_only_its_exact_queue_through_all_newer_outcomes() {
        let fixture = |ahead: u64| {
            let mut f = fixtures_with_attempt(1);
            let mut producer = run_list(&mut f)["workflow_runs"][0].clone();
            producer["event"] = json!("merge_group");
            f.insert(format!("/repos/{REPO}/actions/runs/10"), producer.clone());
            let current = f
                .get_mut(&format!("/repos/{REPO}/actions/runs/99"))
                .unwrap();
            current["event"] = json!("push");
            current["head_repository"] = json!({"id":1});
            current["head_sha"] = producer["head_sha"].clone();
            let mut history = Vec::new();
            for id in 11..11 + ahead {
                let mut run = producer.clone();
                run["id"] = json!(id);
                run["head_sha"] = json!("b".repeat(40));
                let mut job = jobs(&mut f)["jobs"][0].clone();
                job["id"] = json!(id + 100);
                job["run_id"] = json!(id);
                if id == 19 {
                    run["conclusion"] = json!("failure");
                    job["conclusion"] = json!("failure");
                }
                f.insert(format!("/repos/{REPO}/actions/runs/{id}"), run.clone());
                f.insert(
                    format!("/repos/{REPO}/actions/runs/{id}/attempts/1/jobs?per_page=50&page=1"),
                    json!({"total_count":1,"jobs":[job]}),
                );
                history.push(run);
            }
            history.push(producer);
            *run_list(&mut f) = json!({"total_count":history.len(),"workflow_runs":history});
            f
        };
        let mut f = fixture(9);
        let rows = run_managed(&f, 100_000, true).unwrap();
        assert_eq!(rows.len(), 10);
        assert_eq!(
            (rows[8].run_id, rows[8].success, rows[8].inert),
            (19, false, false)
        );
        assert_eq!((rows[9].run_id, rows[9].success), (10, true));
        assert_eq!(run_managed(&f, 100_000, false).unwrap().len(), 8);
        let through_limit = run_managed(&fixture(15), 100_000, true).unwrap();
        assert_eq!(through_limit.len(), 16);
        assert!(through_limit[8..15].iter().all(|j| !j.success && !j.inert));
        assert_eq!(through_limit[15].run_id, 10);
        assert_eq!(run_managed(&fixture(16), 100_000, true).unwrap().len(), 8);

        let current = format!("/repos/{REPO}/actions/runs/99");
        for (field, value) in [
            ("event", json!("pull_request")),
            ("head_sha", json!("c".repeat(40))),
            ("head_repository", json!({"id":2})),
        ] {
            let mut other = f.clone();
            other.get_mut(&current).unwrap()[field] = value;
            assert_eq!(run_managed(&other, 100_000, true).unwrap().len(), 8);
        }
        let jobs19 = format!("/repos/{REPO}/actions/runs/19/attempts/1/jobs?per_page=50&page=1");
        let mut invalid = f.clone();
        invalid.get_mut(&jobs19).unwrap()["total_count"] = json!(2);
        assert!(run_managed(&invalid, 100_000, true).is_err());

        let mut rerun = run_list(&mut f)["workflow_runs"][8].clone();
        rerun["conclusion"] = json!("cancelled");
        rerun["run_attempt"] = json!(2);
        run_list(&mut f)["workflow_runs"][8] = rerun.clone();
        f.insert(format!("/repos/{REPO}/actions/runs/19"), rerun);
        f.insert(
            jobs19.replace("attempts/1/jobs?per_page=50", "attempts/2/jobs?per_page=25"),
            json!({"total_count":0,"jobs":[]}),
        );
        assert_eq!(run_managed(&f, 100_000, true).unwrap().len(), 8);
    }

    fn queue_hint(name: &str, run: u64, job: u64) -> String {
        let url = format!("https://github.com/{REPO}/actions/runs/{run}/job/{job}");
        let line = json!({"what_if":false,"entry":{"name":name,"would_skip":true,"decision":"skip","log":url}});
        format!("2024-01-01T00:00:00.000Z stoop: ci-plan-v1 {line}\n")
    }

    fn merged_pr_history(ahead: u64) -> HashMap<String, Value> {
        let mut f = fixtures_with_attempt(1);
        let mut producer = run_list(&mut f)["workflow_runs"][0].clone();
        producer["event"] = json!("pull_request");
        producer["actor"] = json!({"login":"fixture-user"});
        f.insert(format!("/repos/{REPO}/actions/runs/10"), producer.clone());
        let pushed = "b".repeat(40);
        let current = f
            .get_mut(&format!("/repos/{REPO}/actions/runs/99"))
            .unwrap();
        current["event"] = json!("push");
        current["head_repository"] = json!({"id":1});
        current["head_sha"] = json!(pushed);
        f.insert(
            format!("/repos/{REPO}/actions/jobs/200/logs"),
            json!(queue_hint("test (linux)", 10, 20)),
        );
        let mut runs = Vec::new();
        for id in 11..11 + ahead {
            let mut run = producer.clone();
            run["id"] = json!(id);
            run["event"] = json!("merge_group");
            run["head_sha"] = if id == 12 {
                json!(pushed)
            } else {
                json!("d".repeat(40))
            };
            let mut job = jobs(&mut f)["jobs"][0].clone();
            job["id"] = json!(id + 100);
            job["run_id"] = json!(id);
            job["name"] = json!("lint");
            let mut list = vec![job.clone()];
            if id == 12 {
                job["name"] = json!("stoop plan");
                job["id"] = json!(200);
            } else {
                job["name"] = json!("test (linux)");
                job["id"] = json!(300 + id);
            }
            list.push(job);
            f.insert(format!("/repos/{REPO}/actions/runs/{id}"), run.clone());
            f.insert(
                format!("/repos/{REPO}/actions/runs/{id}/attempts/1/jobs?per_page=50&page=1"),
                json!({"total_count":2,"jobs":list}),
            );
            runs.push(run);
        }
        runs.push(producer);
        *run_list(&mut f) = json!({"total_count":runs.len(),"workflow_runs":runs});
        f
    }

    #[test]
    fn queue_without_a_leg_can_reach_its_merged_pr_but_not_an_unrelated_source() {
        let f = merged_pr_history(9);
        let eligible = BTreeSet::from(["lint", "test (linux)"]);
        let budget = Budget::with_cap(true, 400);
        let rows = run_scoped(&f, 100_000, &budget, Some(&eligible)).unwrap();
        assert_eq!(budget.remaining(), 375);
        let tests: Vec<_> = rows.iter().filter(|j| j.name == "test (linux)").collect();
        assert_eq!(tests.len(), 9);
        let pr = tests.last().unwrap();
        assert!(pr.success && pr.run_id == 10 && pr.sha.is_empty());
        assert_eq!(pr.pr_head, Some("a".repeat(40)));
        assert!(tests[..7].iter().all(|j| j.success));
        assert_eq!(
            (tests[7].run_id, tests[7].success, tests[7].inert),
            (19, false, false)
        );
        let lint: Vec<_> = rows.iter().filter(|j| j.name == "lint").collect();
        assert_eq!(lint.len(), 9);
        assert!(lint[..8].iter().all(|j| j.success));
        assert!(!lint[8].success && !lint[8].inert);

        // No log read if the queue supplied every eligible leg.
        let budget = Budget::with_cap(true, 400);
        let all = BTreeSet::from(["lint"]);
        let rows = run_scoped(&f, 100_000, &budget, Some(&all)).unwrap();
        assert_eq!((rows.len(), budget.remaining()), (16, 380));

        let read = |f: &HashMap<String, Value>, cap| {
            run_scoped(f, 100_000, &Budget::with_cap(true, cap), Some(&eligible))
        };
        let finds_pr = |rows: &[PastJob]| rows.iter().any(|j| j.run_id == 10 && j.success);
        assert!(!finds_pr(&read(&f, 50).unwrap()));
        assert!(finds_pr(&read(&f, 100).unwrap()));
        assert!(finds_pr(&read(&merged_pr_history(15), 400).unwrap()));
        assert!(!finds_pr(&read(&merged_pr_history(16), 400).unwrap()));

        let endpoint = format!("/repos/{REPO}/actions/jobs/200/logs");
        let hint = queue_hint("test (linux)", 10, 20);
        for invalid in [
            hint.replace(REPO, "other/project"),
            hint.replace("\"skip\"", "\"run\""),
            hint.replace("\"what_if\":false", "\"what_if\":true"),
            hint.replace("test (linux)", "unplanned"),
            hint.replace("/job/20", "/job/21"),
            hint.clone() + &hint,
            "2024-01-01T00:00:00Z stoop: ci-plan-v1 {".to_owned(),
        ] {
            let mut other = f.clone();
            other.insert(endpoint.clone(), json!(invalid));
            let rows = read(&other, 400).unwrap();
            assert!(!finds_pr(&rows));
            assert!(rows.iter().any(|j| j.name == "test (linux)" && j.success));
        }
        let mut other = f.clone();
        other.remove(&endpoint);
        assert_eq!(read(&other, 400).unwrap().len(), 16);

        for (field, value) in [
            ("actor", Value::Null),
            ("triggering_actor", json!({"login":"dependabot[bot]"})),
            ("head_repository", json!({"id":2})),
            ("created_at", json!("2020-01-01T00:00:00Z")),
        ] {
            let mut other = f.clone();
            run_list(&mut other)["workflow_runs"][9][field] = value;
            assert_eq!(read(&other, 400).unwrap().len(), 16);
        }
        let mut raced = f.clone();
        raced
            .get_mut(&format!("/repos/{REPO}/actions/runs/10"))
            .unwrap()["head_sha"] = json!("e".repeat(40));
        assert!(read(&raced, 400).is_err());
        let mut canceled = f.clone();
        let retry = format!("/repos/{REPO}/actions/runs/19");
        run_list(&mut canceled)["workflow_runs"][8]["run_attempt"] = json!(2);
        run_list(&mut canceled)["workflow_runs"][8]["conclusion"] = json!("cancelled");
        let updated = run_list(&mut canceled)["workflow_runs"][8].clone();
        canceled.insert(retry.clone(), updated);
        canceled.insert(
            format!("{retry}/attempts/2/jobs?per_page=25&page=1"),
            json!({"total_count":0,"jobs":[]}),
        );
        assert_eq!(read(&canceled, 400).unwrap().len(), 16);
    }

    #[test]
    fn queue_hint_is_optional_and_cannot_take_the_entire_window() {
        let now = Instant::now();
        for remaining in [0, 1, 4, 30, 225] {
            let end = now + Duration::from_secs(remaining);
            let hint = hint_deadline(now, end);
            assert!(hint <= end);
            assert!(hint - now <= Duration::from_secs(5));
            assert_eq!(hint == end, remaining == 0);
        }
        let f = merged_pr_history(9);
        let eligible = BTreeSet::from(["lint", "test (linux)"]);
        // 20 reads for the ordinary eight sources leave the exact half-cap
        // reserve. Neither a hint nor its extension may spend it.
        let budget = Budget::with_cap(true, 40);
        let rows = run_scoped(&f, 100_000, &budget, Some(&eligible)).unwrap();
        assert_eq!((rows.len(), budget.remaining()), (16, 20));
    }

    #[test]
    fn queue_citations_keep_the_ordinary_sources_and_every_intervening_veto() {
        let mut f = merged_pr_history(14);
        let endpoint = format!("/repos/{REPO}/actions/jobs/200/logs");
        let eligible = BTreeSet::from(["lint", "test (linux)", "test (mac)"]);
        let read = |f: &HashMap<String, Value>, budget: &Budget| {
            run_scoped(f, 100_000, budget, Some(&eligible)).unwrap()
        };
        let mut hints = queue_hint("test (linux)", 17, 317);
        f.insert(endpoint.clone(), json!(hints));
        let budget = Budget::with_cap(true, 400);
        let rows = read(&f, &budget);
        assert_eq!(budget.remaining(), 379);
        assert_eq!(rows.len(), 16);
        assert!(rows.iter().any(|r| r.job_id == 317 && r.success));

        // Only the second leg needs position 14 as a candidate. A failure
        // after the first leg's replay must still reach replay_interval.
        for id in 11..=24 {
            if id == 12 {
                continue;
            }
            let path =
                format!("/repos/{REPO}/actions/runs/{id}/attempts/1/jobs?per_page=50&page=1");
            let listing = f.get_mut(&path).unwrap();
            let mut job = listing["jobs"][0].clone();
            job["id"] = json!(500 + id);
            job["name"] = json!("test (mac)");
            listing["jobs"].as_array_mut().unwrap().push(job);
            listing["total_count"] = json!(3);
        }
        hints.push_str(&queue_hint("test (mac)", 24, 524));
        f.insert(endpoint, json!(hints));
        let after_replay =
            format!("/repos/{REPO}/actions/runs/20/attempts/1/jobs?per_page=50&page=1");
        f.get_mut(&after_replay).unwrap()["jobs"][1]["conclusion"] = json!("failure");
        let budget = Budget::with_cap(true, 400);
        let rows = read(&f, &budget);
        assert_eq!(budget.remaining(), 367);
        let by_name = |name: &str| {
            rows.iter()
                .filter(|r| r.name == name)
                .map(|r| (r.job_id, r.success))
                .collect::<Vec<_>>()
        };
        let lint = by_name("lint");
        assert_eq!(lint.len(), 14);
        assert!(lint[..8].iter().all(|(_, success)| *success));
        assert!(lint[8..].iter().all(|(_, success)| !*success));
        let linux = by_name("test (linux)");
        assert_eq!(linux.len(), 13);
        assert!(linux[..7].iter().all(|(_, success)| *success));
        assert!(linux[7..].iter().all(|(_, success)| !*success));
        assert!(rows
            .iter()
            .any(|j| j.job_id == 320 && !j.success && !j.inert));
        let mac = by_name("test (mac)");
        assert_eq!(mac.len(), 13);
        assert_eq!(mac.last(), Some(&(524, true)));
        assert!(mac[..7].iter().all(|(_, success)| *success));
        assert!(mac[7..12].iter().all(|(_, success)| !*success));

        // A wide inventory can't afford a six-run extension. Keep the
        // ordinary candidates; don't fetch a partial chain to the target.
        let names: Vec<_> = (0..162).map(|n| format!("other-{n}")).collect();
        let mut wide = eligible.clone();
        wide.extend(names.iter().map(String::as_str));
        let budget = Budget::with_cap(true, 400);
        let rows = run_scoped(&f, 100_000, &budget, Some(&wide)).unwrap();
        assert_eq!(budget.remaining(), 379);
        assert!(rows.iter().all(|j| j.run_id <= 18));
        assert!(rows.iter().any(|j| j.job_id == 317 && j.success));
    }

    #[test]
    fn busy_history_returns_bounded_recent_prefix_with_failures() {
        let mut f = fixtures();
        let mut runs = Vec::new();
        for id in 10..110 {
            let mut item = f[&format!("/repos/{REPO}/actions/runs/10")].clone();
            item["id"] = json!(id);
            if matches!(id, 11 | 12) {
                item["conclusion"] = json!("failure");
            }
            runs.push(item.clone());
            if id < 18 {
                f.insert(format!("/repos/{REPO}/actions/runs/{id}"), item);
                let mut job = f
                    [&format!("/repos/{REPO}/actions/runs/10/attempts/2/jobs?per_page=25&page=1")]
                    .clone();
                job["jobs"][0]["run_id"] = json!(id);
                job["jobs"][0]["id"] = json!(id + 100);
                if id == 12 {
                    job["jobs"][0]["conclusion"] = json!("failure");
                }
                f.insert(
                    format!("/repos/{REPO}/actions/runs/{id}/attempts/2/jobs?per_page=25&page=1"),
                    job,
                );
            }
        }
        run_list(&mut f)["total_count"] = json!(900);
        run_list(&mut f)["workflow_runs"] = json!(runs);
        let result = run(&f, 100_000).unwrap();
        assert_eq!(result.len(), 8);
        assert!(result[0].success);
        assert!(result[1].success);
        assert!(!result[2].success);
    }

    #[test]
    fn rejects_duplicate_job_ids_and_missing_steps() {
        let mut f = fixtures();
        let first = jobs(&mut f)["jobs"][0].clone();
        jobs(&mut f)["jobs"].as_array_mut().unwrap().push(first);
        jobs(&mut f)["total_count"] = json!(2);
        assert!(run(&f, 100_000).is_err());

        let mut f = fixtures();
        jobs(&mut f)["jobs"][0]
            .as_object_mut()
            .unwrap()
            .remove("steps");
        assert!(run(&f, 100_000).is_err());
    }
}

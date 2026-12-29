//! Read-only collection of Actions evidence. Logs stay in memory and are never returned.
use crate::gh::jobs_per_page;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    mpsc, Mutex,
};
use std::time::{Duration, Instant};

const MAX_BODY: usize = 16 * 1024 * 1024;
const MAX_JOBS: usize = 10_000;
const WORKERS: usize = 4;

fn valid_repo(repo: &str) -> bool {
    let p: Vec<_> = repo.split('/').collect();
    p.len() == 2
        && p.iter().all(|s| {
            !s.is_empty()
                && s.len() <= 100
                && *s != "."
                && *s != ".."
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
}
// Diagnostics can follow the JSON record on the same log line. Reject duplicate fields at
// every depth rather than silently selecting one of two conflicting counter values.
// The flag distinguishes a complete record from a prefix with trailing text.
fn leading_json(s: &str) -> Option<(Value, bool)> {
    use serde::Deserialize;
    struct Unique(Value);
    impl<'de> Deserialize<'de> for Unique {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct Visitor;
            impl<'de> serde::de::Visitor<'de> for Visitor {
                type Value = Unique;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("JSON without duplicate object fields")
                }
                fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Unique, E> {
                    Ok(Unique(json!(v)))
                }
                fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Unique, E> {
                    Ok(Unique(json!(v)))
                }
                fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Unique, E> {
                    Ok(Unique(json!(v)))
                }
                fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Unique, E> {
                    serde_json::Number::from_f64(v)
                        .map(|n| Unique(Value::Number(n)))
                        .ok_or_else(|| E::custom("invalid number"))
                }
                fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Unique, E> {
                    Ok(Unique(json!(v)))
                }
                fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Unique, E> {
                    Ok(Unique(json!(v)))
                }
                fn visit_unit<E: serde::de::Error>(self) -> Result<Unique, E> {
                    Ok(Unique(Value::Null))
                }
                fn visit_none<E: serde::de::Error>(self) -> Result<Unique, E> {
                    Ok(Unique(Value::Null))
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Unique, A::Error> {
                    let mut out = Vec::new();
                    while let Some(Unique(value)) = seq.next_element()? {
                        out.push(value);
                    }
                    Ok(Unique(Value::Array(out)))
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Unique, A::Error> {
                    let mut out = Map::new();
                    while let Some((key, Unique(value))) = map.next_entry::<String, Unique>()? {
                        if out.insert(key, value).is_some() {
                            return Err(serde::de::Error::custom("duplicate field"));
                        }
                    }
                    Ok(Unique(Value::Object(out)))
                }
            }
            d.deserialize_any(Visitor)
        }
    }
    let mut decoder = serde_json::Deserializer::from_str(s);
    let Unique(value) = Unique::deserialize(&mut decoder).ok()?;
    Some((value, decoder.end().is_ok()))
}
fn valid_sha(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
fn safe_text(s: &str) -> Option<&str> {
    (!s.is_empty() && s.len() <= 512 && !s.chars().any(char::is_control)).then_some(s)
}
fn field<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k)?.as_str().and_then(safe_text)
}
fn id(v: &Value, k: &str) -> Option<u64> {
    v.get(k)?.as_u64().filter(|x| *x > 0)
}

// A bounded reader prevents gh's output or a stalled network request from hanging the CLI.
fn get(endpoint: &str, raw: bool) -> Result<Vec<u8>, String> {
    let mut command = Command::new("gh");
    command.args(["api", "--hostname", "github.com", "--method", "GET"]);
    if raw {
        command.args(["-H", "Accept: application/vnd.github.raw+json"]);
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    if endpoint.ends_with("/logs") {
        command.args(crate::gh::log_escape_flag(deadline));
    }
    let mut child = command
        .arg(endpoint)
        .current_dir("/")
        .env("GH_PROMPT_DISABLED", "1")
        .env("GH_PAGER", "cat")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "GitHub request failed".to_string())?;
    let mut pipe = child.stdout.take().ok_or("GitHub request failed")?;
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut b = Vec::new();
        let r = pipe
            .by_ref()
            .take((MAX_BODY + 1) as u64)
            .read_to_end(&mut b)
            .map(|_| b);
        let _ = tx.send(r);
    });
    let data = match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(v)) if v.len() <= MAX_BODY => v,
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            return Err("GitHub response unavailable or too large".into());
        }
    };
    loop {
        match child.try_wait() {
            Ok(Some(s)) if s.success() => return Ok(data),
            Ok(Some(_)) | Err(_) => return Err("GitHub request failed".into()),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("GitHub request timed out".into());
            }
        }
    }
}
fn get_json(endpoint: &str) -> Result<Value, String> {
    serde_json::from_slice(&get(endpoint, false)?).map_err(|_| "Invalid GitHub response".into())
}

// Keep pagination and validation independent of the transport for fixture tests.
fn jobs_with<F>(
    run: u64,
    attempt: u64,
    started: Option<u64>,
    base: &str,
    mut fetch: F,
) -> Result<(Vec<Value>, Vec<Value>), String>
where
    F: FnMut(&str) -> Result<Value, String>,
{
    let mut all = Vec::new();
    let mut inherited = Vec::new();
    let mut ids = BTreeSet::new();
    let mut expected = None;
    let width = jobs_per_page(attempt);
    for page in 1..=MAX_JOBS.div_ceil(width) {
        let endpoint = format!(
            "{base}/actions/runs/{run}/attempts/{attempt}/jobs?per_page={width}&page={page}"
        );
        let data = fetch(&endpoint)?;
        let n = data
            .get("total_count")
            .and_then(Value::as_u64)
            .ok_or("Incomplete job listing")? as usize;
        if expected.replace(n).is_some_and(|old| old != n) || n > MAX_JOBS {
            return Err("Inconsistent job listing".into());
        }
        let list = data
            .get("jobs")
            .and_then(Value::as_array)
            .ok_or("Incomplete job listing")?;
        if list.len() > width {
            return Err("Invalid job listing".into());
        }
        for job in list {
            let jid = id(job, "id").ok_or("Invalid job identity")?;
            // A failed-only rerun can give an earlier result a new job ID
            // and the current run_attempt. Its execution clocks stay put.
            let copied = attempt > 1
                && !pending(job)
                && predates(started, &job["started_at"], &job["completed_at"]);
            if !ids.insert(jid)
                || id(job, "run_id") != Some(run)
                || job.get("run_attempt").is_some_and(|a| {
                    a.as_u64()
                        .is_none_or(|n| n != attempt && !(copied && n > 0 && n < attempt))
                })
                || field(job, "name").is_none()
            {
                return Err("Invalid job identity".into());
            }
            if copied {
                inherited.push(json!({"id":jid, "name":job["name"]}));
            } else {
                all.push(job.clone());
            }
        }
        // The listing includes the copies, even though the report doesn't.
        if ids.len() == n {
            return Ok((all, inherited));
        }
        if ids.len() > n || list.is_empty() {
            return Err("Incomplete job listing".into());
        }
    }
    Err("Job listing exceeds limit".into())
}

pub(super) fn attempt_start(start: &Value, end: &Value) -> Option<u64> {
    let start = utc(start.as_str()?)?;
    if !end.is_null() && utc(end.as_str()?)? < start {
        return None;
    }
    Some(start)
}

pub(super) fn predates(attempt_start: Option<u64>, start: &Value, end: &Value) -> bool {
    attempt_start.is_some_and(|boundary| {
        start
            .as_str()
            .and_then(utc)
            .zip(end.as_str().and_then(utc))
            .is_some_and(|(a, b)| a <= b && b < boundary)
    })
}

pub(super) fn utc(s: &str) -> Option<u64> {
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
    let n = |a, z| -> Option<i64> {
        let x = &b[a..z];
        if !x.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(x).ok()?.parse().ok()
    };
    let (y, m, d, h, mi, se) = (
        n(0, 4)?,
        n(5, 7)?,
        n(8, 10)?,
        n(11, 13)?,
        n(14, 16)?,
        n(17, 19)?,
    );
    if y < 1970 || !(1..=12).contains(&m) || h > 23 || mi > 59 || se > 59 {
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
    let yo = yy - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let day = era * 146097 + yo * 365 + yo / 4 - yo / 100 + (153 * mp + 2) / 5 + d - 1 - 719468;
    u64::try_from(day * 86400 + h * 3600 + mi * 60 + se).ok()
}
fn observed_now() -> Option<String> {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    let days = i64::try_from(seconds / 86400).ok()? + 719468;
    let era = days / 146097;
    let doe = days - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    let day_seconds = seconds % 86400;
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        day_seconds / 3600,
        day_seconds / 60 % 60,
        day_seconds % 60
    ))
}
fn pending(job: &Value) -> bool {
    match field(job, "status") {
        Some(status) => status != "completed",
        None => field(job, "conclusion").is_none(),
    }
}
fn not_run(job: &Value) -> bool {
    field(job, "conclusion") == Some("skipped") || crate::ci::cancelled_before_assignment(job)
}
fn stamp(v: &Value, name: &str) -> Option<String> {
    field(v, name)
        .filter(|s| utc(s).is_some())
        .map(str::to_string)
}
fn reason(s: &str) -> &'static str {
    let s = s.to_ascii_lowercase();
    if s.contains("forced") || s.contains("stoop_full") || s.contains("stoop_off") {
        "forced"
    } else if s.contains("no candidate") || s.contains("no proof") || s.contains("no pass") {
        "no candidate"
    } else if s.contains("unavailable") || s.contains("missing") || s.contains("log") {
        "proof unavailable"
    } else if s == "proved" || s.contains("unchanged") {
        "proved"
    } else if s.contains("env") {
        "changed environment"
    } else if s.contains("changed") || s.contains("input") {
        "changed input"
    } else {
        "other"
    }
}
fn key(s: &str) -> Option<&str> {
    (!s.is_empty()
        && s.len() <= 256
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b)))
    .then_some(s)
}
fn command(k: &str) -> Value {
    json!({"key":k,"decision":"unknown","reason":null,"ms":null,"source":"unknown","lookup_ms":null,"prior_ms":null,"replay":null,"shared":null,"guard":null})
}
const MAX_COMPARISON_MS: u64 = 4_320_000_000_000;

fn deadline_key(rest: &str) -> Option<&str> {
    let (k, duration) = rest.split_once(" passed STOOP_LOOKUP_TIMEOUT (")?;
    let seconds = duration.strip_suffix("s); running it plainly")?;
    // The producer prints a positive integer. Zero disables the deadline.
    if seconds.starts_with('0') || !seconds.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    seconds.parse::<u64>().ok()?;
    key(k)
}

// A failed or --no-record fallback can be counted as failed or ran instead
// of untraced. All other executions must already have decision markers.
fn untraced_gap(
    t: &Value,
    marked: &BTreeMap<String, Value>,
    replays: usize,
) -> Option<(u64, u64, bool)> {
    let counter = |k: &str| t.get(k).and_then(Value::as_u64);
    let gap = counter("commands")?.checked_sub(marked.len() as u64)?;
    let other = gap.checked_sub(counter("untraced")?)?;
    if gap == 0 || other > counter("ran")?.checked_add(counter("failed")?)? {
        return None;
    }
    let mut skips = 0;
    let mut early = 0;
    for c in marked.values() {
        match c["decision"].as_str()? {
            "skip" => skips += 1,
            "early" => early += 1,
            "run" => {}
            _ => return None,
        }
    }
    // Failed includes would-skip-failed. Do not count the same row twice.
    let runs = ["ran", "recorded", "unrecorded", "would_skip", "failed"]
        .iter()
        .try_fold(0u64, |sum, k| sum.checked_add(counter(k)?))?;
    let ms = counter("command_ms")?;
    let saved = counter("saved_ms")?;
    let exceeds = |k: &str, limit| {
        t.get(k)
            .is_some_and(|n| n.as_u64().is_none_or(|n| n > limit))
    };
    if runs.checked_sub(other)? != marked.len() as u64 - skips - early
        || counter("skipped")? != skips
        || exceeds("skipped_shared", skips)
        || counter("exited_early")? != early
        || exceeds("would_exit_early", runs)
        || exceeds("guard_refused_commands", runs)
        || counter("would_skip_failed")? > counter("failed")?
        || counter("plain")? != 0
        || counter("off")? != 0
        || t["mode"] == "off"
        || replays as u64 > skips
        || (skips + early == 0 && saved != 0)
        || ms > MAX_COMPARISON_MS
        || counter("lookup_ms").is_none()
    {
        return None;
    }
    Some((gap, ms, other == 0))
}

fn plain_run(k: &str, ms: u64) -> Value {
    let mut c = command(k);
    c["decision"] = json!("run");
    c["reason"] = json!("other");
    c["ms"] = json!(ms);
    c["source"] = json!("measured");
    c["without_ms"] = json!(ms);
    c["with_ms"] = json!(ms);
    c
}

fn clock(s: &str) -> Option<u64> {
    let (minutes, rest) = s.split_once(':')?;
    let (seconds, millis) = rest.split_once('.')?;
    if minutes.is_empty()
        || seconds.len() != 2
        || millis.len() != 3
        || !minutes
            .bytes()
            .chain(seconds.bytes())
            .chain(millis.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let seconds: u64 = seconds.parse().ok()?;
    if seconds >= 60 {
        return None;
    }
    let result = minutes
        .parse::<u64>()
        .ok()?
        .checked_mul(60_000)?
        .checked_add(seconds * 1_000)?
        .checked_add(millis.parse().ok()?)?;
    (result <= MAX_COMPARISON_MS).then_some(result)
}

fn saved_pair(s: &str) -> Option<(&str, u64, u64)> {
    let (saved, rest) = s.split_once(" for ")?;
    let (k, rest) = rest.split_once(" (")?;
    let (before, rest) = rest.split_once(" recorded, ")?;
    let spent = rest.strip_suffix(" spent)")?;
    let (saved, before, spent) = (clock(saved)?, clock(before)?, clock(spent)?);
    (saved == before.saturating_sub(spent)).then_some((key(k)?, before, spent))
}
// The producer uses a fixed guard vocabulary; never echo arbitrary keys as categories.
fn guard_count(k: &str, n: u64) -> bool {
    crate::guard_diag::Counts::parse(&format!("{k}={n}")).is_some()
}
fn add_guards(out: &mut Map<String, Value>, counts: &Map<String, Value>) {
    for (k, v) in counts {
        if let Some(n) = v.as_u64().filter(|n| guard_count(k, *n)) {
            let old = out.get(k).and_then(Value::as_u64).unwrap_or(0);
            out.insert(k.clone(), json!(old.saturating_add(n)));
        }
    }
}
// ANSI sequences are transport formatting, not part of a Stoop record.
fn without_ansi(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            result.push(c);
            continue;
        }
        match chars.next() {
            Some('[') => {
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            Some(']') => {
                while let Some(c) = chars.next() {
                    if c == '\u{7}' {
                        break;
                    }
                    if c == '\u{1b}' && chars.peek() == Some(&'\\') {
                        chars.next();
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    result
}
pub(super) fn valid_log(repo: &str, s: &str) -> bool {
    let prefix = format!("https://github.com/{repo}/actions/runs/");
    let Some(tail) = s.strip_prefix(&prefix) else {
        return false;
    };
    let Some((r, j)) = tail.split_once("/job/") else {
        return false;
    };
    r.parse::<u64>()
        .ok()
        .is_some_and(|x| x > 0 && x.to_string() == r)
        && j.parse::<u64>()
            .ok()
            .is_some_and(|x| x > 0 && x.to_string() == j)
}
fn plan_entry(v: &Value, repo: &str, shadow: bool) -> Option<Value> {
    let job = key(field(v, "job")?)?;
    let name = field(v, "name")?;
    let k = key(field(v, "key")?)?;
    let decision = field(v, "decision")?;
    if decision != "run" && decision != "skip" {
        return None;
    }
    let would_skip = v.get("would_skip")?.as_bool()?;
    let commands = super::savings::commands(v.get("commands"), would_skip).ok()?;
    let why = reason(field(v, "reason")?);
    let log = v
        .get("log")
        .and_then(Value::as_str)
        .filter(|s| valid_log(repo, s));
    let reused = super::reused(v.get("reused")).ok()?;
    if reused.as_ref().is_some_and(|refs| {
        commands
            .as_array()
            .is_none_or(|items| items.len() < refs.len())
            || log.is_none()
            || !would_skip
            || field(v, "reason") != Some("proved")
            || !(decision == "skip" && !shadow || decision == "run" && shadow)
    }) {
        return None;
    }
    // Old planner runner_class values described the execution platform.
    // Only a class derived from the actual declaration can price an omission.
    let declared = field(v, "declared_runner_class")
        .filter(|s| super::price::info(s, Some("private")).is_some());
    let mut entry = json!({"job":job,"name":name,"key":k,"decision":decision,"would_skip":would_skip,"reason":why,"log":log,"commands":commands,"declared_runner_class":declared});
    // A signed pass has no job log; its signer and ref are its evidence.
    if let Some(signed) = v.get("signed").and_then(super::signed) {
        if log.is_none() {
            entry["signed"] = signed;
        }
    }
    if let Some(reused) = reused {
        entry["reused"] = json!(reused);
    }
    Some(entry)
}

#[derive(Default)]
struct Evidence {
    totals: Option<Value>,
    commands: Vec<Value>,
    timing_without_totals: bool,
    guards: Map<String, Value>,
    plan: Vec<Value>,
    modes: BTreeSet<bool>,
    checkout: Option<String>,
    tested: BTreeSet<String>,
    families: BTreeSet<(String, String)>,
    malformed: bool,
    scope: Option<String>,
    family: Option<String>,
    version: Option<String>,
}
fn parse_log(bytes: &[u8], repo: &str) -> Evidence {
    let mut e = Evidence::default();
    let mut cmds: BTreeMap<String, Value> = BTreeMap::new();
    let mut times: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    let mut pairs: BTreeMap<String, Vec<(String, Option<u64>, u64)>> = BTreeMap::new();
    let mut old_early = BTreeSet::new();
    let mut saved: BTreeMap<String, Vec<(u64, u64)>> = BTreeMap::new();
    let mut decisions: BTreeMap<String, usize> = BTreeMap::new();
    let mut peer_skips = BTreeSet::new();
    let mut marker_lines = 0;
    let mut handoff_retry = false;
    let mut unavailable_runs = 0;
    let mut receipts = 0;
    let mut retry_recorded = false;
    let mut deadlines = BTreeSet::new();
    let mut unkeyed_timeouts = 0;
    let mut recording_evidence = false;
    let mut fallback_conflict = false;
    let mut expecting_checkout = false;
    let mut other_checkouts = BTreeSet::new();
    let mut replay_count = 0usize;
    for raw_line in String::from_utf8_lossy(bytes).lines() {
        let cleaned;
        let line = if raw_line.contains('\u{1b}') {
            cleaned = without_ansi(raw_line);
            cleaned.as_str()
        } else {
            raw_line
        };
        // GitHub log lines prefix the message with an ISO timestamp.
        let body = line.split_once(' ').map_or(line, |(a, b)| {
            if a.len() >= 20
                && a.as_bytes().get(10) == Some(&b'T')
                && a.ends_with('Z')
                && a.bytes()
                    .all(|c| c.is_ascii_digit() || b"-:TZ.".contains(&c))
            {
                b
            } else {
                line
            }
        });
        if expecting_checkout {
            let sha = body.trim().trim_matches(|c| c == '\'' || c == '"');
            if valid_sha(sha) {
                if e.checkout.is_none() {
                    e.checkout = Some(sha.to_ascii_lowercase());
                } else {
                    other_checkouts.insert(sha.to_ascii_lowercase());
                }
            }
            expecting_checkout = false;
        }
        if body.contains("git log -1 --format=%H") {
            expecting_checkout = true;
        }
        if let Some(rest) = body.strip_prefix("CI context checker checkout: ") {
            if let Some((checker, tested)) = rest.split_once("; tested checkout: ") {
                if valid_sha(checker) && valid_sha(tested) {
                    let tested = tested.to_ascii_lowercase();
                    // A tracked gate can check out its protected code first. Reattribute
                    // only when this job's own log corroborates both sides of the pair.
                    if e.checkout
                        .as_ref()
                        .is_some_and(|sha| sha.eq_ignore_ascii_case(checker))
                        && other_checkouts.contains(&tested)
                    {
                        e.checkout = Some(tested.clone());
                    }
                    e.tested.insert(tested);
                }
            }
        }
        if let Some(rest) = body
            .strip_prefix("stoop: ci-pass-v1 ")
            .or_else(|| body.strip_prefix("stoop: ci-pass-v2 "))
        {
            let parts: Vec<_> = rest.split_ascii_whitespace().collect();
            receipts += 1;
            if parts.len() >= 4
                && key(parts[0]).is_some()
                && valid_sha(parts[1])
                && key(parts[2]).is_some()
                && parts[3]
                    .strip_prefix("p-")
                    .is_some_and(|x| x.len() == 32 && x.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                // A failed final lookup can restart a stopped command with
                // the same refusal as its first lookup. Require the recorded
                // pass for this key after both starts, before either clock.
                retry_recorded = unavailable_runs == 2
                    && decisions.get(parts[2]) == Some(&2)
                    && times.is_empty()
                    && pairs.is_empty()
                    && e.totals.is_none();
                e.families
                    .insert((parts[0].to_string(), parts[1].to_ascii_lowercase()));
            }
        }
        // A later step cannot be part of a ledger snapshot already printed.
        if e.totals.is_some()
            && (body.starts_with("stoop: lookup for ")
                || body.starts_with("stoop: lookup timed out")
                || body.starts_with("stoop: ci-time-"))
        {
            fallback_conflict = true;
        }
        if let Some(rest) = body.strip_prefix("stoop: lookup for ") {
            match deadline_key(rest) {
                Some(k) => fallback_conflict |= !deadlines.insert(k.to_owned()),
                None => fallback_conflict = true,
            }
        } else if body == "stoop: lookup timed out; running without a proof" {
            unkeyed_timeouts += 1;
        } else if body.starts_with("stoop: run ") || body.starts_with("stoop: skip ") {
            marker_lines += 1;
        } else if body.starts_with("stoop: recorded ") || body.starts_with("stoop: not recorded: ")
        {
            recording_evidence = true;
        } else if body.starts_with("stoop: savings unknown ")
            || body.starts_with("stoop: lookup timed out")
        {
            fallback_conflict = true;
        }
        if let Some(rest) = body.strip_prefix("stoop: ci-time-v3 ") {
            if let Some((v, complete)) = leading_json(rest) {
                fallback_conflict |= !complete;
                if let Some(k) = field(&v, "key").and_then(key) {
                    let decision = field(&v, "decision").unwrap_or("");
                    let full = v.get("full_ms");
                    let work = v.get("work_ms").and_then(Value::as_u64);
                    let valid = v.as_object().is_some_and(|o| o.len() == 4)
                        && matches!(decision, "run" | "skip" | "early")
                        && full.is_some_and(|n| {
                            n.is_null() || n.as_u64().is_some_and(|n| n <= MAX_COMPARISON_MS)
                        })
                        && work.is_some_and(|n| n <= MAX_COMPARISON_MS)
                        && match (decision, full.and_then(Value::as_u64), work) {
                            ("run", Some(f), Some(w)) => f == w,
                            ("skip", _, Some(w)) => w == 0,
                            ("early", Some(f), Some(w)) => w <= f,
                            ("early", None, Some(_)) => true,
                            _ => false,
                        };
                    pairs.entry(k.to_owned()).or_default().push((
                        if valid {
                            decision.to_owned()
                        } else {
                            String::new()
                        },
                        full.and_then(Value::as_u64),
                        work.unwrap_or(0),
                    ));
                    if !valid {
                        e.malformed = true;
                    }
                } else {
                    e.malformed = true;
                }
            } else {
                e.malformed = true;
            }
        } else if let Some(rest) = body.strip_prefix("stoop: ci-time-v2 ") {
            fallback_conflict = true;
            // A draft marker cannot supply work, but it can disqualify a partial
            // execution from being mistaken for a completed legacy run.
            if let Some((v, _)) = leading_json(rest) {
                if field(&v, "decision") == Some("early") {
                    if let Some(k) = field(&v, "key").and_then(key) {
                        old_early.insert(k.to_owned());
                    }
                }
            }
        } else if let Some(rest) = body.strip_prefix("stoop: saved ") {
            if let Some((k, before, spent)) = saved_pair(rest) {
                saved.entry(k.to_owned()).or_default().push((before, spent));
            } else if !rest.split_once(" as ").is_some_and(|(store, cache)| {
                !store.is_empty() && !cache.is_empty() && !rest.contains(" for ")
            }) {
                // The cache post-step also says "saved STORE as KEY".
                // A malformed timing must still flag the job.
                e.malformed = true;
            }
        } else if let Some(rest) = body.strip_prefix("stoop: ci-time-v1 ") {
            if let Some((v, true)) = leading_json(rest) {
                if let (Some(k), Some(ms)) = (
                    field(&v, "key").and_then(key),
                    v.get("ms").and_then(Value::as_u64),
                ) {
                    fallback_conflict |= v.as_object().is_none_or(|o| o.len() != 2);
                    times.entry(k.to_string()).or_default().push(ms);
                } else {
                    e.malformed = true;
                }
            } else {
                e.malformed = true;
            }
        } else if let Some(rest) = body.strip_prefix("stoop: totals ") {
            if let Some((v, complete)) = leading_json(rest) {
                fallback_conflict |= !complete;
                if v.is_object() && e.totals.is_none() {
                    e.scope = field(&v, "scope").map(str::to_string);
                    e.family = field(&v, "job").and_then(key).map(str::to_string);
                    e.totals = Some(v);
                } else {
                    e.malformed = true;
                }
            } else {
                e.malformed = true;
            }
        } else if let Some(rest) = body.strip_prefix("stoop: ci-plan-v1 ") {
            if let Ok(v) = serde_json::from_str::<Value>(rest) {
                if let Some(mode) = v.get("what_if").and_then(Value::as_bool) {
                    e.modes.insert(mode);
                    let entries: Vec<&Value> =
                        if let Some(a) = v.get("entries").and_then(Value::as_array) {
                            a.iter().collect()
                        } else {
                            v.get("entry").into_iter().collect()
                        };
                    if entries.is_empty() {
                        e.malformed = true;
                    }
                    for item in entries {
                        if let Some(x) = plan_entry(item, repo, mode) {
                            e.plan.push(x)
                        } else {
                            e.malformed = true
                        }
                    }
                } else {
                    e.malformed = true;
                }
            } else {
                e.malformed = true;
            }
        } else if let Some(rest) = body.strip_prefix("stoop: guard-refusals ") {
            if let Ok(v) = serde_json::from_str::<Value>(rest) {
                if let Some(scopes) = v.get("scopes").and_then(Value::as_array) {
                    for scope in scopes {
                        if let Some(counts) = scope.get("counts").and_then(Value::as_object) {
                            add_guards(&mut e.guards, counts);
                        }
                    }
                }
            }
        } else if let Some(rest) = body
            .strip_prefix("stoop: run full ")
            .and_then(|rest| rest.split_once(" ("))
        {
            if let Some(k) = key(rest.0) {
                *decisions.entry(k.to_owned()).or_default() += 1;
                let c = cmds.entry(k.to_owned()).or_insert_with(|| command(k));
                c["decision"] = json!("run");
                c["reason"] = json!("forced");
            }
        } else if let Some(rest) = body
            .strip_prefix("stoop: skip ")
            .or_else(|| body.strip_prefix("stoop: run "))
        {
            if let Some((k, detail)) = rest.split_once(": ") {
                if let Some(k) = key(k) {
                    if detail == "pass store unavailable" && body.starts_with("stoop: run ") {
                        unavailable_runs += 1;
                    }
                    // A peer stop whose final recheck failed restarts the
                    // same invocation. It has one ledger row and one clock.
                    handoff_retry |= detail == "inputs changed during peer handoff"
                        && body.starts_with("stoop: run ")
                        && cmds.get(k).is_some_and(|c| c["decision"] == "run")
                        && !times.contains_key(k)
                        && !pairs.contains_key(k)
                        && e.totals.is_none();
                    // A successful peer handoff logs its final lookup as a
                    // skip before announcing the exit. This is only a possible
                    // match until the early clock and ledger corroborate it.
                    if body.starts_with("stoop: skip ")
                        && decisions.get(k) == Some(&1)
                        && cmds
                            .get(k)
                            .is_some_and(|c| c["decision"] == "run" && c["reason"] != "forced")
                        && !times.contains_key(k)
                        && !pairs.contains_key(k)
                        && !saved.contains_key(k)
                        && e.totals.is_none()
                    {
                        peer_skips.insert(k.to_owned());
                    }
                    *decisions.entry(k.to_owned()).or_default() += 1;
                    let c = cmds.entry(k.to_owned()).or_insert_with(|| command(k));
                    c["decision"] = json!(if body.starts_with("stoop: skip ") {
                        "skip"
                    } else {
                        "run"
                    });
                    c["reason"] = json!(reason(detail));
                    if c["decision"] == "skip" {
                        if let Some((_, t)) = detail.rsplit_once('(') {
                            if let Some(n) =
                                t.split_once("ms)").and_then(|(s, _)| s.parse::<u64>().ok())
                            {
                                c["lookup_ms"] = json!(n);
                            }
                        }
                        if let Some((_, t)) = detail.split_once("the recorded run took ") {
                            if let Some(ms) = t
                                .split_whitespace()
                                .next()
                                .and_then(|x| x.strip_suffix("ms"))
                                .and_then(|x| x.parse::<u64>().ok())
                            {
                                c["prior_ms"] = json!(ms);
                            }
                        }
                    }
                }
            }
        } else if let Some(k) = body
            .strip_prefix("stoop: shared a pass for ")
            .and_then(|s| s.split_whitespace().next())
            .and_then(key)
        {
            cmds.entry(k.to_string()).or_insert_with(|| command(k))["shared"] = json!(true);
        } else if let Some(k) = body
            .strip_prefix("stoop: exited early: a peer passed ")
            .and_then(key)
        {
            let c = cmds.entry(k.to_string()).or_insert_with(|| command(k));
            if c["decision"] != "skip" || pairs.contains_key(k) || e.totals.is_some() {
                peer_skips.remove(k);
            }
            c["decision"] = json!("early");
        } else if body.starts_with("stoop: ci-time-")
            || body.starts_with("stoop: totals")
            || body.starts_with("stoop: exited early")
            || body.starts_with("stoop: shared a pass for ")
        {
            fallback_conflict = true;
        }
        if body.starts_with("stoop: replaying the log recorded ") {
            replay_count += 1;
        }
        let version = body.strip_prefix("stoop ").or_else(|| {
            body.strip_prefix("stoop: ")
                .and_then(|s| s.split_whitespace().next())
        });
        if let Some(v) = version {
            let numeric = v.strip_prefix('v').unwrap_or(v);
            if numeric
                .split('.')
                .next()
                .is_some_and(|x| x.parse::<u64>().is_ok())
                && v.len() <= 32
                && v.bytes()
                    .all(|x| x.is_ascii_alphanumeric() || b".-+".contains(&x))
            {
                e.version = Some(v.to_string());
            }
        }
    }
    if (handoff_retry || (retry_recorded && receipts == 1))
        && marker_lines == 2
        && cmds.len() == 1
        && !e.malformed
        && !fallback_conflict
        && saved.is_empty()
        && times.len() == 1
        && pairs.len() == 1
        && deadlines.is_empty()
        && unkeyed_timeouts == 0
        && replay_count == 0
    {
        let (k, c) = cmds.first_key_value().unwrap();
        if let Some(t) = &e.totals {
            if decisions.get(k) == Some(&2)
                && c["decision"] == "run"
                && t["commands"] == 1
                && t["recorded"] == 1
                && [
                    "skipped",
                    "failed",
                    "untraced",
                    "exited_early",
                    "ran",
                    "would_skip",
                    "unrecorded",
                    "saved_ms",
                ]
                .iter()
                .all(|name| t[*name] == 0)
                && times.get(k).is_some_and(|v| {
                    v.len() == 1 && t["command_ms"] == v[0] && v[0] <= MAX_COMPARISON_MS
                })
                && pairs.get(k).is_some_and(|v| {
                    // A retried lookup without an explicit handoff marker
                    // needs distinct cumulative and completed-command clocks.
                    v.len() == 1
                        && v[0].0 == "run"
                        && v[0].2 <= times[k][0]
                        && (handoff_retry || v[0].2 < times[k][0])
                })
            {
                decisions.insert(k.clone(), 1);
            }
        }
    }
    // Collapse only the ordered run -> skip -> exit -> clock sequence.
    // Two real invocations of one key must never share a clock.
    if !peer_skips.is_empty() && !e.malformed && !fallback_conflict {
        if let Some(t) = &e.totals {
            let early = cmds.values().filter(|c| c["decision"] == "early").count();
            let skips = cmds.values().filter(|c| c["decision"] == "skip").count();
            let runs = ["ran", "recorded", "unrecorded", "would_skip", "failed"]
                .into_iter()
                .try_fold(0u64, |sum, name| sum.checked_add(t[name].as_u64()?));
            if t["commands"] == cmds.len()
                && t["exited_early"] == early
                && t["skipped"] == skips
                && runs == Some((cmds.len() - early - skips) as u64)
                && ["untraced", "plain", "off"]
                    .iter()
                    .all(|name| t[*name] == 0)
                && decisions.len() == cmds.len()
                && marker_lines == cmds.len() + peer_skips.len()
                && replay_count <= skips + early
                && unkeyed_timeouts == 0
                && deadlines.is_empty()
            {
                for k in peer_skips {
                    if decisions.get(&k) == Some(&2)
                        && cmds[&k]["decision"] == "early"
                        && !old_early.contains(&k)
                        && !times.contains_key(&k)
                        && saved.get(&k).is_none_or(|v| v.len() == 1)
                        && pairs.get(&k).is_some_and(|v| {
                            v.len() == 1
                                && v[0].0 == "early"
                                && v[0].1.is_some()
                                && t["command_ms"].as_u64().is_some_and(|total| {
                                    if cmds.len() == 1 {
                                        v[0].2 == total
                                    } else {
                                        v[0].2 <= total
                                    }
                                })
                        })
                    {
                        decisions.insert(k, 1);
                    }
                }
            }
        }
    }
    for (k, c) in &mut cmds {
        if decisions.get(k) == Some(&1)
            && c["decision"] == "run"
            && !pairs.contains_key(k)
            && !old_early.contains(k)
        {
            if let Some(values) = times
                .get(k)
                .filter(|values| values.len() == 1 && values[0] <= MAX_COMPARISON_MS)
            {
                c["ms"] = json!(values[0]);
                c["source"] = json!("measured");
            }
        }
        if decisions.get(k) != Some(&1) {
            c["prior_ms"] = Value::Null;
            continue;
        }
        let decision = match c["decision"].as_str() {
            Some("run") => "run",
            Some("skip") => "skip",
            Some("early") => "early",
            _ => "unknown",
        };
        let pair = if let Some(values) = pairs.get(k) {
            // A v3 record takes precedence even when its full duration is unknown.
            c["prior_ms"] = Value::Null;
            if values.len() == 1 && values[0].0 == decision {
                let (_, before, work) = &values[0];
                before.map(|before| (before, *work))
            } else {
                None
            }
        } else if decision == "skip" {
            if let Some(values) = saved.get(k) {
                // As with v3, distinguish an exact clock from a bare prior.
                c["prior_ms"] = Value::Null;
                values
                    .first()
                    .filter(|_| values.len() == 1)
                    .map(|v| (v.0, 0))
            } else {
                // A prior duration alone doesn't say the skip finished.
                // Normalize legacy skips only with the job's final ledger.
                None
            }
        } else {
            None
        };
        if let Some((before, spent)) = pair {
            c["without_ms"] = json!(before);
            c["with_ms"] = json!(spent);
        }
    }
    e.timing_without_totals = e.totals.is_none()
        && (unkeyed_timeouts > 0
            || !deadlines.is_empty()
            || !pairs.is_empty()
            || !times.is_empty());
    // Validate the entire set before inserting anything. Pairing by key alone
    // would let an unrelated clock fill a missing command's slot.
    if let Some((gap, command_ms, plain_only)) = e
        .totals
        .as_ref()
        .filter(|_| {
            !e.malformed
                && !fallback_conflict
                && marker_lines == decisions.len()
                && decisions.len() == cmds.len()
                && (!cmds.is_empty()
                    || (!recording_evidence
                        && e.families.is_empty()
                        && e.plan.is_empty()
                        && e.guards.is_empty()))
        })
        .and_then(|t| untraced_gap(t, &cmds, replay_count))
    {
        let mut untimed = deadlines.iter().filter(|k| !pairs.contains_key(*k));
        let missing = untimed.next();
        let orphan_count = pairs.keys().filter(|k| !cmds.contains_key(*k)).count();
        // The ledger and v1 measure the same interval. A v3 command-only
        // duration may legitimately differ; never subtract v3 from the total.
        let remaining = times.values().try_fold(command_ms, |total, clock| {
            total.checked_sub(*clock.first()?)
        });
        let all_clocks = !cmds.values().any(|c| c["decision"] == "early")
            && times.len() as u64
                == gap + cmds.values().filter(|c| c["decision"] == "run").count() as u64;
        if remaining.is_some()
            && (!all_clocks || remaining == Some(0))
            && (plain_only
                || (all_clocks && missing.is_none())
                || (gap == 1
                    && missing.is_some()
                    && cmds.is_empty()
                    && pairs.is_empty()
                    && times.is_empty()))
            && (deadlines.len() + unkeyed_timeouts) as u64 <= gap
            && deadlines.iter().all(|k| !cmds.contains_key(k))
            && untimed.next().is_none()
            && (orphan_count + usize::from(missing.is_some())) as u64 == gap
            && pairs.iter().all(|(k, values)| {
                values.len() == 1
                    && cmds
                        .get(k)
                        .map_or_else(|| values[0].0 == "run", |c| c["decision"] == values[0].0)
            })
            && times.iter().all(|(k, values)| {
                values.len() == 1
                    && values[0] <= MAX_COMPARISON_MS
                    && (cmds.get(k).is_some_and(|c| c["decision"] == "run")
                        || pairs.get(k).is_some_and(|pair| pair[0].0 == "run"))
            })
            && saved.iter().all(|(k, values)| {
                values.len() == 1
                    && cmds
                        .get(k)
                        .is_some_and(|c| c["decision"] == "skip" || c["decision"] == "early")
            })
        {
            // Only v1 shares the ledger's clock. When exactly one legacy
            // deadline lacks a clock, its time is the job total less every
            // other execution. Skips add no work; early stops are ambiguous.
            if let Some(k) = missing {
                let exact = unkeyed_timeouts == 0
                    && !cmds.values().any(|c| c["decision"] == "early")
                    && cmds
                        .iter()
                        .all(|(key, c)| c["decision"] == "skip" || times.contains_key(key))
                    && pairs
                        .iter()
                        .all(|(key, values)| values[0].0 == "skip" || times.contains_key(key));
                if exact {
                    if let Some(ms) = remaining {
                        let mut c = plain_run(k, ms);
                        if !times.is_empty() {
                            c["source"] = json!("derived");
                        }
                        cmds.insert(k.clone(), c);
                    }
                }
            }
            // v1 and the aggregate use a separately sampled ledger clock.
            // Always use the explicit, equal v3 clocks for these runs.
            for (k, values) in &pairs {
                if !cmds.contains_key(k) {
                    cmds.insert(k.clone(), plain_run(k, values[0].2));
                }
            }
        }
    }
    if replay_count == 1 {
        let skipped: Vec<_> = cmds
            .values_mut()
            .filter(|c| c["decision"] == "skip")
            .collect();
        if skipped.len() == 1 {
            skipped.into_iter().next().unwrap()["replay"] = json!(true);
        }
    }
    e.commands = cmds.into_values().collect();
    if let Some(t) = &e.totals {
        if let Some(counts) = t.get("guard_refused").and_then(Value::as_object) {
            // Totals and the separate line describe the same counts, not independent events.
            let mut totals_guards = Map::new();
            add_guards(&mut totals_guards, counts);
            if !totals_guards.is_empty() {
                e.guards = totals_guards;
            }
        }
        let candidates: Vec<usize> = e
            .commands
            .iter()
            .enumerate()
            .filter_map(|(i, c)| (c["decision"] == "run").then_some(i))
            .collect();
        let counter = |k: &str| t.get(k).and_then(Value::as_u64);
        // Guard totals belong to the job. Attribute them to a command only
        // when there is exactly one possible recipient.
        if !e.malformed
            && counter("commands") == Some(1)
            && counter("guard_refused_commands") == Some(1)
            && !e.guards.is_empty()
        {
            if let [only] = e.commands.as_mut_slice() {
                if only["decision"] == "run"
                    && only["key"]
                        .as_str()
                        .is_some_and(|k| decisions.get(k) == Some(&1))
                {
                    only["guard"] = json!(e
                        .guards
                        .keys()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(", "));
                }
            }
        }
        let denominator = counter("commands").and_then(|n| {
            ["skipped", "exited_early", "untraced", "plain", "off"]
                .iter()
                .try_fold(n, |remaining, k| remaining.checked_sub(counter(k)?))
        });
        // The total includes time spent by untraced/plain/off commands, so it cannot
        // be apportioned to traced commands when any of those categories is present.
        let clock_compatible = ["exited_early", "untraced", "plain", "off"]
            .iter()
            .all(|k| counter(k) == Some(0));
        if denominator == Some(candidates.len() as u64)
            && clock_compatible
            && candidates.iter().all(|i| {
                e.commands[*i]["key"].as_str().is_some_and(|k| {
                    decisions.get(k) == Some(&1) && !pairs.contains_key(k) && !old_early.contains(k)
                })
            })
        {
            let unknown: Vec<usize> = candidates
                .iter()
                .copied()
                .filter(|i| e.commands[*i]["ms"].is_null())
                .collect();
            if unknown.len() == 1 {
                let known = candidates
                    .iter()
                    .filter_map(|i| e.commands[*i]["ms"].as_u64())
                    .try_fold(0u64, u64::checked_add);
                if let Some(ms) = t
                    .get("command_ms")
                    .and_then(Value::as_u64)
                    .zip(known)
                    .and_then(|(total, known)| total.checked_sub(known))
                {
                    e.commands[unknown[0]]["ms"] = json!(ms);
                    e.commands[unknown[0]]["source"] = json!(if candidates.len() == 1 {
                        "measured"
                    } else {
                        "derived"
                    });
                }
            }
        }
    }
    e
}

fn totals(v: &Value) -> Option<Value> {
    let obj = v.as_object()?;
    let mut out = Map::new();
    // Only counters are retained. Never copy arbitrary fields from a log.
    for k in [
        "commands",
        "skipped",
        "ran",
        "recorded",
        "failed",
        "exited_early",
        "command_ms",
        "saved_ms",
        "lookup_ms",
        "would_skip",
        "would_skip_failed",
        "untraced",
        "skipped_shared",
        "queued",
        "published",
        "publish_failed",
        "queue_failed",
        "unconfirmed",
        "would_exit_early",
        "contested",
        "unrecorded",
        "plain",
        "off",
        "dropped",
        "guard_refused_commands",
    ] {
        out.insert(
            k.to_string(),
            obj.get(k)
                .filter(|v| v.as_u64().is_some())
                .cloned()
                .unwrap_or(Value::Null),
        );
    }
    for k in ["mode", "store"] {
        if let Some(s) = field(v, k) {
            let value = match (k, s) {
                ("mode", "on" | "off" | "shadow") => s,
                ("store", "restored" | "verified" | "untrusted" | "cold" | "none" | "unknown") => s,
                _ => "other",
            };
            out.insert(k.into(), json!(value));
        } else {
            out.insert(k.into(), Value::Null);
        }
    }
    out.insert(
        "full".into(),
        v.get("full")
            .and_then(Value::as_bool)
            .map_or(Value::Null, |x| json!(x)),
    );
    Some(Value::Object(out))
}
fn workflow_path(s: &str) -> Option<&str> {
    let p = s.split('@').next()?;
    let name = p.strip_prefix(".github/workflows/")?;
    (!name.is_empty()
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|x| x.is_ascii_alphanumeric() || b"-_.".contains(&x))
        && (name.ends_with(".yml") || name.ends_with(".yaml")))
    .then_some(p)
}
type WorkflowJobs = BTreeMap<String, (String, Vec<String>)>;
// Only a local reusable workflow runs at the caller's observed revision.
// Don't claim that planning was absent across an uninspected call boundary.
fn may_plan(
    text: &str,
    jobs: &Map<String, Value>,
    seen: &mut BTreeSet<String>,
    load: &mut impl FnMut(&str) -> Option<String>,
) -> bool {
    if text.contains("stoop plan") || text.contains("stoop-plan") {
        return true;
    }
    for call in jobs.values().filter_map(|job| job.get("uses")) {
        let Some(path) = call.as_str().and_then(|s| s.strip_prefix("./")) else {
            return true;
        };
        if workflow_path(path) != Some(path) {
            return true;
        }
        if !seen.insert(path.to_owned()) {
            continue;
        }
        if seen.len() > 20 {
            return true;
        }
        let Some(source) = load(path) else {
            return true;
        };
        let Ok(doc) = crate::gha::workflow::parse_document(&source) else {
            return true;
        };
        let Some(nested) = doc.get("jobs").and_then(Value::as_object) else {
            return true;
        };
        if may_plan(&source, nested, seen, load) {
            return true;
        }
    }
    false
}

fn workflow_jobs(
    text: &str,
    mut load: impl FnMut(&str) -> Option<String>,
) -> Option<(WorkflowJobs, bool)> {
    let doc = crate::gha::workflow::parse_document(text).ok()?;
    let jobs = doc.get("jobs")?.as_object()?;
    let mut out = BTreeMap::new();
    for (id, job) in jobs {
        key(id)?;
        let name = job.get("name").and_then(Value::as_str).unwrap_or(id);
        let needs = match job.get("needs") {
            None => vec![],
            Some(Value::String(s)) => vec![key(s)?.to_string()],
            Some(Value::Array(a)) => a
                .iter()
                .map(|v| key(v.as_str()?).map(str::to_string))
                .collect::<Option<Vec<_>>>()?,
            _ => return None,
        };
        out.insert(id.clone(), (name.to_owned(), needs));
    }
    Some((out, may_plan(text, jobs, &mut BTreeSet::new(), &mut load)))
}
fn observed_checkout(evidence: &[Option<Evidence>]) -> (Option<String>, bool, bool) {
    let checkouts: BTreeSet<_> = evidence
        .iter()
        .flatten()
        .filter(|e| e.totals.is_some() || !e.commands.is_empty())
        .filter_map(|e| e.checkout.clone())
        .collect();
    let tested: BTreeSet<_> = evidence
        .iter()
        .flatten()
        .flat_map(|e| e.tested.iter().cloned())
        .collect();
    let conflict = checkouts.len() > 1
        || tested.len() > 1
        || (!tested.is_empty() && !checkouts.is_empty() && tested != checkouts);
    let checkout = if !conflict && tested.len() == 1 {
        tested.iter().next().cloned()
    } else if !conflict && tested.is_empty() && checkouts.len() == 1 {
        checkouts.iter().next().cloned()
    } else {
        None
    };
    let tracked_only = checkout.is_some() && tested.is_empty();
    (checkout, conflict, tracked_only)
}
fn observed_runner_class(job: &Value) -> Option<&'static str> {
    super::price::labels(job.get("labels"))
        .ok()
        .flatten()
        .and_then(|labels| super::price::classify(&labels, field(job, "runner_group_name"), true))
        .filter(|class| {
            !class.starts_with("namespace-")
                || field(job, "runner_name").is_some_and(|n| n.starts_with("nsc-runner-"))
        })
}

fn build_job(
    job: &Value,
    evidence: Option<Evidence>,
    sha: Option<&str>,
    wf: Option<&WorkflowJobs>,
) -> (Value, Evidence) {
    let name = field(job, "name").unwrap_or("unknown");
    let status = if pending(job) {
        field(job, "status").unwrap_or("pending")
    } else {
        field(job, "conclusion").unwrap_or("unknown")
    };
    let available = evidence.is_some();
    let mut e = evidence.unwrap_or_default();
    let mut warnings = Vec::<&str>::new();
    let matched: Vec<_> = wf
        .into_iter()
        .flat_map(|m| m.iter())
        .filter(|(id, (n, _))| name == n || name == id.as_str())
        .collect();
    let receipt_family = if e.families.len() == 1 {
        e.families
            .iter()
            .next()
            .filter(|(_, source_sha)| Some(source_sha.as_str()) == sha)
            .and_then(|(id, _)| wf.and_then(|jobs| jobs.get_key_value(id)))
    } else {
        None
    };
    let totals_family = e
        .family
        .as_ref()
        .and_then(|id| wf.and_then(|jobs| jobs.get_key_value(id)));
    let selected = if matched.len() == 1 {
        Some((matched[0].0, matched[0].1))
    } else {
        receipt_family.or(totals_family)
    };
    let family = selected.map(|(id, _)| id.as_str());
    let needs = selected.map(|(_, (_, needs))| needs);
    let start = stamp(job, "started_at");
    let end = stamp(job, "completed_at");
    let seconds = if pending(job) || not_run(job) {
        None
    } else {
        start
            .as_deref()
            .and_then(utc)
            .zip(end.as_deref().and_then(utc))
            .and_then(|(a, b)| b.checked_sub(a))
    };
    let data = e.totals.as_ref().and_then(totals);
    let interrupted = !pending(job) && !not_run(job) && matches!(status, "cancelled" | "timed_out");
    if interrupted {
        warnings.push("Job interrupted; only finished commands have measured work");
    }
    let coverage = if pending(job) {
        "pending"
    } else if not_run(job) {
        "not-run"
    } else if !available {
        warnings.push("Job log unavailable");
        "unavailable"
    } else if let Some(t) = &e.totals {
        let count = t.get("commands").and_then(Value::as_u64);
        let known = e
            .commands
            .iter()
            .filter(|c| c["decision"] != "unknown")
            .count() as u64;
        if count == Some(known)
            && !e.malformed
            && [
                "ran",
                "skipped",
                "recorded",
                "failed",
                "exited_early",
                "command_ms",
                "saved_ms",
                "lookup_ms",
                "would_skip",
                "would_skip_failed",
                "untraced",
            ]
            .iter()
            .all(|k| t.get(k).and_then(Value::as_u64).is_some())
        {
            "complete"
        } else {
            warnings.push("Command evidence is incomplete");
            "partial"
        }
    } else if interrupted || !e.commands.is_empty() || e.timing_without_totals {
        warnings.push("Totals unavailable");
        "partial"
    } else {
        "untracked"
    };
    let c = std::mem::take(&mut e.commands);
    (
        json!({"id":id(job,"id"),"name":name,"family":family,"needs":needs,"scope":e.scope,"version":e.version,"conclusion":status,"started":start,"completed":end,"seconds":seconds,"coverage":coverage,"totals":data,"commands":c,"guards":e.guards,"warnings":warnings}),
        e,
    )
}

fn one(repo: &str, run: (u64, Option<u64>)) -> Result<Value, String> {
    if run.0 == 0 || run.1 == Some(0) {
        return Err("Invalid run identity".into());
    }
    let base = format!("/repos/{repo}");
    let meta = get_json(&format!("{base}/actions/runs/{}", run.0))?;
    if id(&meta, "id") != Some(run.0)
        || meta
            .pointer("/repository/full_name")
            .and_then(Value::as_str)
            .is_none_or(|s| !s.eq_ignore_ascii_case(repo))
    {
        return Err("Run does not belong to repository".into());
    }
    let attempt = run
        .1
        .or_else(|| id(&meta, "run_attempt"))
        .ok_or("Run attempt unavailable")?;
    let meta = if run.1.is_some() {
        get_json(&format!("{base}/actions/runs/{}/attempts/{attempt}", run.0))?
    } else {
        meta
    };
    if id(&meta, "id") != Some(run.0)
        || id(&meta, "run_attempt") != Some(attempt)
        || meta
            .pointer("/repository/full_name")
            .and_then(Value::as_str)
            .is_none_or(|s| !s.eq_ignore_ascii_case(repo))
    {
        return Err("Run attempt identity mismatch".into());
    }
    let sha = field(&meta, "head_sha")
        .filter(|s| valid_sha(s))
        .ok_or("Invalid run commit")?
        .to_ascii_lowercase();
    let github_pr = meta
        .get("pull_requests")
        .and_then(Value::as_array)
        .and_then(|prs| {
            let numbers: Option<BTreeSet<u64>> = prs.iter().map(|pr| id(pr, "number")).collect();
            numbers
                .filter(|numbers| numbers.len() == 1)
                .and_then(|numbers| numbers.into_iter().next())
        });
    let visibility = meta
        .pointer("/repository/visibility")
        .and_then(Value::as_str)
        .and_then(|v| match v {
            "public" => Some("public"),
            "private" | "internal" => Some("private"),
            _ => None,
        })
        .or_else(|| {
            meta.pointer("/repository/private")
                .and_then(Value::as_bool)
                .map(|v| if v { "private" } else { "public" })
        });
    let started = attempt_start(&meta["run_started_at"], &meta["updated_at"]);
    let (jobs, copied) = jobs_with(run.0, attempt, started, &base, get_json)?;
    let next = AtomicUsize::new(0);
    let evidence = Mutex::new(
        (0..jobs.len())
            .map(|_| None)
            .collect::<Vec<Option<Evidence>>>(),
    );
    std::thread::scope(|scope| {
        for _ in 0..WORKERS.min(jobs.len()) {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= jobs.len() {
                    break;
                }
                if pending(&jobs[i]) || not_run(&jobs[i]) {
                    continue;
                }
                let endpoint = format!("{base}/actions/jobs/{}/logs", id(&jobs[i], "id").unwrap());
                if let Ok(bytes) = get(&endpoint, false) {
                    let parsed = parse_log(&bytes, repo);
                    evidence.lock().unwrap()[i] = Some(parsed);
                }
            });
        }
    });
    let evidence = evidence.into_inner().map_err(|_| "Log collection failed")?;
    // Reconcile the tested tree across tracked jobs and explicit checkout receipts.
    let (checkout, checkout_conflict, tracked_only) = observed_checkout(&evidence);
    let wf = checkout.as_ref().and_then(|sha| {
        let load = |path: &str| {
            let bytes = get(&format!("{base}/contents/{path}?ref={sha}"), true).ok()?;
            String::from_utf8(bytes).ok()
        };
        let source = load(workflow_path(field(&meta, "path")?)?)?;
        workflow_jobs(&source, load)
    });
    let mut rendered = Vec::new();
    let mut decisions = Vec::new();
    let mut planner_jobs = Vec::new();
    let mut plan_malformed = false;
    let mut modes = BTreeSet::new();
    let mut warnings = Vec::new();
    let mut incomplete = wf.is_none() || !copied.is_empty();
    if wf.is_none() {
        warnings.push("Workflow at the observed checkout is unavailable");
    }
    if checkout_conflict {
        warnings.push("Tracked jobs or tested-checkout receipts disagree");
    } else if tracked_only {
        warnings.push("Checkout is observed in Stoop-tracked jobs only");
    }
    for (j, log) in jobs.iter().zip(evidence) {
        if log.is_none() && !pending(j) && !not_run(j) {
            incomplete = true;
        }
        let (mut row, e) = build_job(j, log, checkout.as_deref(), wf.as_ref().map(|x| &x.0));
        if attempt > 1 && started.is_some() && id(j, "run_attempt") == Some(attempt) {
            row["attempt"] = json!(attempt);
        }
        let runner_class = observed_runner_class(j);
        row["runner_class"] = json!(runner_class);
        if e.malformed {
            incomplete = true;
            if !e.modes.is_empty() {
                plan_malformed = true;
            }
        }
        if !e.modes.is_empty() {
            if let Some(job_id) = id(j, "id") {
                planner_jobs.push(job_id);
            }
        }
        decisions.extend(e.plan);
        modes.extend(e.modes);
        rendered.push(row);
    }
    let pending_count = rendered
        .iter()
        .filter(|j| j["coverage"] == "pending")
        .count();
    let same_run = std::env::var("GITHUB_RUN_ID")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        == Some(run.0)
        && std::env::var("GITHUB_RUN_ATTEMPT")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            == Some(attempt)
        && std::env::var("GITHUB_REPOSITORY")
            .ok()
            .is_some_and(|v| v.eq_ignore_ascii_case(repo));
    if same_run {
        if let Ok(family) = std::env::var("GITHUB_JOB") {
            let matches: Vec<_> = rendered
                .iter()
                .enumerate()
                .filter(|(_, j)| {
                    j["coverage"] == "pending" && (j["family"] == family || j["name"] == family)
                })
                .map(|(i, _)| i)
                .collect();
            if matches.len() == 1 {
                rendered[matches[0]]["reporter"] = json!(true);
            }
        }
    }
    let state = if plan_malformed || modes.len() > 1 {
        warnings.push("Conflicting planner modes");
        "unknown"
    } else if modes.contains(&true) {
        "shadow"
    } else if modes.contains(&false) {
        "active"
    } else if incomplete || wf.as_ref().is_some_and(|x| x.1) {
        warnings.push("No planner receipt found; workflow or log evidence is inconclusive");
        "unknown"
    } else {
        "absent"
    };
    if state == "active" {
        for d in &decisions {
            if d["decision"] == "skip"
                && rendered
                    .iter()
                    .any(|j| j["name"] == d["name"] && j["coverage"] != "not-run")
            {
                warnings.push("Planner omission conflicts with a started job");
                break;
            }
        }
    }
    let mut report = json!({"id":run.0,"attempt":attempt,"event":field(&meta,"event").unwrap_or("unknown"),"workflow":field(&meta,"name").unwrap_or("unknown"),"workflow_id":id(&meta,"workflow_id"),"github_pr":github_pr,"ref":field(&meta,"head_branch"),"sha":sha,"checkout":checkout,"conclusion":field(&meta,"conclusion").or_else(|| field(&meta,"status")).unwrap_or("unknown"),"started":stamp(&meta,"run_started_at"),"completed":if field(&meta,"status")==Some("completed") || field(&meta,"conclusion").is_some() {stamp(&meta,"updated_at")} else {None}, "observed":observed_now(),"pending":pending_count,"visibility":visibility,"jobs":rendered,"plan":{"state":state,"jobs":planner_jobs,"entries":decisions,"warnings":[]},"warnings":warnings});
    if !copied.is_empty() {
        // Keep only the local identity veto. Hosted totals iterate jobs.
        report["copied_jobs"] = Value::Array(copied);
    }
    Ok(report)
}

pub(crate) fn collect(
    repo: &str,
    run: (u64, Option<u64>),
    compare: Option<(u64, Option<u64>)>,
) -> Result<Value, String> {
    if !valid_repo(repo) {
        return Err("Invalid repository".into());
    }
    let mut runs = vec![one(repo, run)?];
    if let Some(other) = compare {
        runs.push(one(repo, other)?);
    }
    Ok(json!({"schema":"stoop.ci.report/1","repo":repo,"runs":runs}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_workflow_calls_need_evidence_at_the_same_revision() {
        let root = "jobs:\n  verify:\n    uses: ./.github/workflows/check.yml\n  again:\n    uses: ./.github/workflows/check.yml\n";
        let mut calls = Vec::new();
        let (_, uncertain) = workflow_jobs(root, |p| {
            calls.push(p.to_owned());
            Some("jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps: []\n".into())
        })
        .unwrap();
        assert!(!uncertain);
        assert_eq!(calls, [".github/workflows/check.yml"]);
        assert!(workflow_jobs(root, |_| None).unwrap().1);
        assert!(
            workflow_jobs(root, |_| Some(
                "jobs:\n  build:\n    steps:\n      - run: stoop plan --ci\n".into()
            ))
            .unwrap()
            .1
        );
        assert!(
            workflow_jobs(
                "jobs:\n  build:\n    uses: org/repo/.github/workflows/ci.yml@v1\n",
                |_| panic!("external workflow")
            )
            .unwrap()
            .1
        );
    }
    #[test]
    fn pagination_rejects_duplicate_and_incomplete() {
        let page = |start, end, count| {
            let jobs = (start..=end)
                .map(|id| json!({"id":id,"run_id":8,"run_attempt":1,"name":"build"}))
                .collect::<Vec<_>>();
            json!({"total_count": count, "jobs": jobs})
        };
        let mut start = 1;
        let (all, copied) = jobs_with(8, 1, None, "/repos/a/b", |_| {
            let data = page(start, start + 49, 10_000);
            start += 50;
            Ok(data)
        })
        .unwrap();
        assert!(copied.is_empty());
        assert_eq!(all.len(), 10_000);
        assert_eq!(all.last().unwrap()["id"], 10_000);
        for (end, count) in [(50, 101), (51, 51), (1, 10_001)] {
            assert!(jobs_with(8, 1, None, "/repos/a/b", |_| Ok(page(1, end, count))).is_err());
        }
        assert!(jobs_with(8, 1, None, "/repos/a/b", |_| Ok(
            json!({"total_count":1,"jobs":[]})
        ))
        .is_err());
    }
    #[test]
    fn namespace_pricing_requires_observed_runner_identity() {
        let mut job = json!({"labels":["nscloud-ubuntu-24.04-amd64-2x4"],"runner_group_name":"Namespace","runner_name":"nsc-runner-123"});
        assert_eq!(
            observed_runner_class(&job),
            Some("namespace-linux-amd64-2x4")
        );
        job["runner_name"] = json!("other");
        assert_eq!(observed_runner_class(&job), None);
        job.as_object_mut().unwrap().remove("runner_name");
        assert_eq!(observed_runner_class(&job), None);
    }

    #[test]
    fn comparison_parses_many_historical_exact_clocks() {
        let mut log = String::new();
        for i in 0..20 {
            log.push_str(&format!("stoop: skip cmd-{i}: the recorded run took 1200ms (3ms)\nstoop: saved 0:01.151 for cmd-{i} (0:01.234 recorded, 0:00.083 spent)\n"));
        }
        let e = parse_log(log.as_bytes(), "example/project");
        assert_eq!(e.commands.len(), 20);
        assert!(e
            .commands
            .iter()
            .all(|c| c["without_ms"] == 1234 && c["with_ms"] == 0));
    }

    #[test]
    fn comparison_uses_exact_unambiguous_invocation_pairs() {
        let log = concat!(
            "stoop: run run-1: no pass\n",
            "stoop: ci-time-v1 {\"key\":\"run-1\",\"ms\":100}\n",
            "stoop: ci-time-v2 {\"key\":\"run-1\",\"decision\":\"run\",\"with_ms\":130,\"without_ms\":100}\n",
            "stoop: skip skip-1: the recorded run took 1200ms (3ms)\n",
            "stoop: saved 0:01.151 for skip-1 (0:01.234 recorded, 0:00.083 spent)\n",
            "stoop: run early-1: no pass\n",
            "stoop: exited early: a peer passed early-1\n",
            "stoop: ci-time-v3 {\"key\":\"early-1\",\"decision\":\"early\",\"full_ms\":200,\"work_ms\":150}\n",
            "stoop: skip dup-1: unchanged (2ms)\n",
            "stoop: saved 0:00.008 for dup-1 (0:00.010 recorded, 0:00.002 spent)\n",
            "stoop: saved 0:00.008 for dup-1 (0:00.010 recorded, 0:00.002 spent)\n",
            "stoop: run old-early: no pass\n",
            "stoop: exited early: a peer passed old-early\n",
            "stoop: ci-time-v2 {\"key\":\"old-early\",\"decision\":\"early\",\"with_ms\":130,\"without_ms\":200}\n",
            "stoop: saved 0:00.008 for old-early (0:00.010 recorded, 0:00.002 spent)\n",
            "stoop: run missing-early-marker: no pass\n",
            "stoop: ci-time-v1 {\"key\":\"missing-early-marker\",\"ms\":12}\n",
            "stoop: ci-time-v2 {\"key\":\"missing-early-marker\",\"decision\":\"early\",\"with_ms\":130,\"without_ms\":200}\n",
            "stoop: skip null-1: the recorded run took 10ms (2ms)\n",
            "stoop: saved 0:00.008 for null-1 (0:00.010 recorded, 0:00.002 spent)\n",
            "stoop: ci-time-v3 {\"key\":\"null-1\",\"decision\":\"skip\",\"full_ms\":null,\"work_ms\":0}\n",
            "stoop: skip zero-1: unchanged (0ms)\n",
            "stoop: ci-time-v3 {\"key\":\"zero-1\",\"decision\":\"skip\",\"full_ms\":0,\"work_ms\":0}\n",
            "stoop: skip bad-1: the recorded run took 10ms (2ms)\n",
            "stoop: ci-time-v3 {\"key\":\"bad-1\",\"decision\":\"skip\",\"full_ms\":10,\"work_ms\":2}\n",
        );
        let e = parse_log(log.as_bytes(), "example/project");
        let command = |key: &str| e.commands.iter().find(|c| c["key"] == key).unwrap();
        assert_eq!(command("run-1")["ms"], 100);
        assert_eq!(command("run-1")["source"], "measured");
        assert_eq!(
            (
                command("skip-1")["without_ms"].as_u64(),
                command("skip-1")["with_ms"].as_u64()
            ),
            (Some(1234), Some(0))
        );
        assert_eq!(
            (
                command("early-1")["without_ms"].as_u64(),
                command("early-1")["with_ms"].as_u64()
            ),
            (Some(200), Some(150))
        );
        assert_eq!(
            (
                command("zero-1")["without_ms"].as_u64(),
                command("zero-1")["with_ms"].as_u64()
            ),
            (Some(0), Some(0))
        );
        for key in ["dup-1", "old-early", "null-1", "bad-1"] {
            assert!(command(key).get("without_ms").is_none());
            assert!(command(key).get("with_ms").is_none());
        }
        assert!(command("missing-early-marker")["ms"].is_null());
        assert!(command("dup-1")["prior_ms"].is_null());
        assert!(command("null-1")["prior_ms"].is_null());
        assert!(command("bad-1")["prior_ms"].is_null());
        assert!(e.malformed);
    }

    #[test]
    fn v3_reports_command_work_without_wrapper_time() {
        let log = concat!(
            "stoop: run build: no pass\n",
            "stoop: ci-time-v3 {\"key\":\"build\",\"decision\":\"run\",\"full_ms\":120,\"work_ms\":120}\n",
            "stoop: skip cached: unchanged (8ms)\n",
            "stoop: ci-time-v3 {\"key\":\"cached\",\"decision\":\"skip\",\"full_ms\":60000,\"work_ms\":0}\n",
            "stoop: run raced: no pass\n",
            "stoop: exited early: a peer passed raced\n",
            "stoop: ci-time-v3 {\"key\":\"raced\",\"decision\":\"early\",\"full_ms\":180000,\"work_ms\":110000}\n",
            "stoop: run long: no pass\n",
            "stoop: exited early: a peer passed long\n",
            "stoop: ci-time-v3 {\"key\":\"long\",\"decision\":\"early\",\"full_ms\":65000,\"work_ms\":65000}\n",
            "stoop: skip unknown: unchanged (3ms)\n",
            "stoop: ci-time-v3 {\"key\":\"unknown\",\"decision\":\"skip\",\"full_ms\":null,\"work_ms\":0}\n",
        );
        let e = parse_log(log.as_bytes(), "example/project");
        let pair = |key: &str| {
            let c = e.commands.iter().find(|c| c["key"] == key).unwrap();
            c["without_ms"].as_u64().zip(c["with_ms"].as_u64())
        };
        assert_eq!(pair("build"), Some((120, 120)));
        assert_eq!(pair("cached"), Some((60000, 0)));
        assert_eq!(pair("raced"), Some((180000, 110000)));
        assert_eq!(pair("long"), Some((65000, 65000)));
        assert_eq!(pair("unknown"), None);
        assert!(!e.malformed);
    }

    const DEADLINE: &str =
        "stoop: lookup for test/abc-1 passed STOOP_LOOKUP_TIMEOUT (30s); running it plainly\n";
    const V1: &str = "stoop: ci-time-v1 {\"key\":\"test/abc-1\",\"ms\":12}\n";
    const V3: &str = "stoop: ci-time-v3 {\"key\":\"test/abc-1\",\"decision\":\"run\",\"full_ms\":13,\"work_ms\":13}\n";

    fn untraced_totals(ms: u64) -> Value {
        json!({"commands":1,"skipped":0,"ran":0,"recorded":0,"unrecorded":0,
            "failed":0,"exited_early":0,"would_skip":0,"would_skip_failed":0,
            "untraced":1,"plain":0,"off":0,"command_ms":ms,"saved_ms":0,"lookup_ms":30000})
    }

    fn fallback_report(log: &str, totals: &Value) -> Value {
        report_for_log(&format!("{log}stoop: totals {totals}\n"))
    }

    fn report_for_log(log: &str) -> Value {
        let (job, _) = build_job(
            &json!({"id":1,"name":"Test","conclusion":"success"}),
            Some(parse_log(log.as_bytes(), "example/project")),
            None,
            None,
        );
        let mut data = json!({"repo":"example/project","runs":[{
            "jobs":[job], "plan":{"state":"unknown","entries":[]}
        }]});
        crate::report::savings::normalize(&mut data).unwrap();
        data["runs"][0].take()
    }

    #[test]
    fn unmarked_run_uses_v3_for_throttles_and_deadlines() {
        for log in [
            V3.to_owned(),
            format!("{V1}{V3}"),
            format!("{DEADLINE}{V1}{V3}"),
        ] {
            let run = fallback_report(&log, &untraced_totals(12));
            let job = &run["jobs"][0];
            assert_eq!(job["coverage"], "complete");
            let c = &job["commands"][0];
            assert_eq!(c["key"], "test/abc-1");
            assert_eq!(c["decision"], "run");
            assert_eq!(c["reason"], "other");
            assert_eq!(c["ms"], 13);
            assert_eq!(c["source"], "measured");
            assert_eq!(
                run["comparison"],
                json!({"without_ms":13,"with_ms":13,"matched":1,"unmatched":0})
            );
            assert_eq!(run["savings"]["realized_ms"], 0);
            assert_eq!(run["savings"]["unknown"], 0);
        }
    }

    #[test]
    fn unmarked_run_in_a_mixed_job_does_not_take_the_remainder() {
        let mut log = format!(
            "{V1}stoop: skip cached: unchanged (8ms)\n\
             stoop: ci-time-v3 {{\"key\":\"cached\",\"decision\":\"skip\",\"full_ms\":50,\"work_ms\":0}}\n"
        );
        for i in 0..16 {
            log.push_str(&format!(
                "stoop: run other-{i}: no pass\n\
                 stoop: ci-time-v3 {{\"key\":\"other-{i}\",\"decision\":\"run\",\"full_ms\":10,\"work_ms\":10}}\n"
            ));
        }
        log.push_str(V3);
        let mut totals = untraced_totals(172);
        totals["commands"] = json!(18);
        totals["recorded"] = json!(16);
        totals["skipped"] = json!(1);
        totals["saved_ms"] = json!(42);
        let run = fallback_report(&log, &totals);
        assert_eq!(run["jobs"][0]["coverage"], "complete");
        assert_eq!(
            run["comparison"],
            json!({"without_ms":223,"with_ms":173,"matched":18,"unmatched":0})
        );
        assert_eq!(run["savings"]["realized_ms"], 50);
        assert_eq!(run["savings"]["unknown"], 0);
    }

    #[test]
    fn legacy_deadline_uses_only_the_single_measured_command_clock() {
        for (seconds, ms) in [(1, 0), (30, 412), (300, MAX_COMPARISON_MS)] {
            let line = DEADLINE.replace("(30s)", &format!("({seconds}s)"));
            let log = format!("2026-01-01T00:00:00.123Z {line}");
            let run = fallback_report(&log, &untraced_totals(ms));
            let job = &run["jobs"][0];
            assert_eq!(job["coverage"], "complete");
            let c = &job["commands"][0];
            assert_eq!(c["key"], "test/abc-1");
            assert_eq!(c["reason"], "other");
            assert_eq!(c["ms"], ms);
            assert_eq!(c["source"], "measured");
            assert_eq!(
                run["comparison"],
                json!({"without_ms":ms,"with_ms":ms,"matched":1,"unmatched":0})
            );
            assert_eq!(run["savings"]["unknown"], 0);
            assert_eq!(run["savings"]["realized_ms"], 0);
        }
    }

    #[test]
    fn one_legacy_deadline_uses_only_complete_ledger_clocks_in_a_mixed_job() {
        let mut totals = untraced_totals(73);
        totals["commands"] = json!(4);
        totals["untraced"] = json!(2);
        totals["recorded"] = json!(1);
        totals["skipped"] = json!(1);
        let mut log = format!(
            "{V1}{V3}stoop: skip cached: unchanged (8ms)\n\
             stoop: ci-time-v3 {{\"key\":\"cached\",\"decision\":\"skip\",\"full_ms\":50,\"work_ms\":0}}\n\
             stoop: run build: no pass\n\
             stoop: ci-time-v3 {{\"key\":\"build\",\"decision\":\"run\",\"full_ms\":34,\"work_ms\":34}}\n"
        );
        let timeout = DEADLINE.replace("test/abc-1", "plain");
        log.push_str(&timeout);
        let missing = fallback_report(&log, &totals);
        assert_eq!(missing["comparison"]["unmatched"], 1);
        assert_eq!(missing["jobs"][0]["coverage"], "partial");
        log.push_str("stoop: ci-time-v1 {\"key\":\"build\",\"ms\":33}\n");
        let complete = fallback_report(&log, &totals);
        assert_eq!(complete["jobs"][0]["coverage"], "complete");
        let plain = complete["jobs"][0]["commands"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["key"] == "plain")
            .unwrap();
        assert_eq!(plain["source"], "derived");
        assert_eq!(plain["without_ms"], 28);
        assert_eq!(plain["with_ms"], 28);
        assert_eq!(complete["savings"]["realized_ms"], 50);
        totals["command_ms"] = json!(44);
        let inconsistent = fallback_report(&log, &totals);
        // The two known v1 clocks alone exceed the ledger total. Neither
        // unmarked command is attributable, but the marked skip still counts.
        assert_eq!(inconsistent["comparison"]["unmatched"], 2);
        assert_eq!(inconsistent["savings"]["realized_ms"], 50);
        assert_eq!(inconsistent["jobs"][0]["coverage"], "partial");
    }

    #[test]
    fn explicit_plain_clocks_must_balance_even_for_failed_or_no_record_launches() {
        let log = format!("{DEADLINE}{V1}{V3}");
        for field in ["failed", "ran", "untraced"] {
            let mut totals = untraced_totals(12);
            totals["untraced"] = json!(0);
            totals[field] = json!(1);
            let actual = fallback_report(&log, &totals);
            assert_eq!(actual["comparison"]["matched"], 1);
            assert_eq!(actual["savings"]["realized_ms"], 0);
            assert_eq!(actual["jobs"][0]["totals"][field], 1);
            for ms in [5, 14] {
                totals["command_ms"] = json!(ms);
                let bad = fallback_report(&log, &totals);
                assert_eq!(bad["jobs"][0]["coverage"], "partial");
                assert_eq!(bad["comparison"]["matched"], 0);
            }
        }
    }

    #[test]
    fn mixed_deadline_balances_legacy_v1_but_never_later_or_interrupted_work() {
        let mut totals = untraced_totals(42);
        totals["commands"] = json!(2);
        totals["recorded"] = json!(1);
        let other = V1.replace("test/abc-1", "build");
        let measured = format!("stoop: run build: no pass\n{other}");
        let mixed = fallback_report(&format!("{measured}{DEADLINE}"), &totals);
        let plain = &mixed["jobs"][0]["commands"][1];
        assert_eq!(plain["source"], "derived");
        assert_eq!(plain["with_ms"], 30);
        assert_eq!(plain["without_ms"], 30);
        let late = report_for_log(&format!("{measured}stoop: totals {totals}\n{DEADLINE}"));
        assert_eq!(late["jobs"][0]["coverage"], "partial");
        assert_eq!(late["jobs"][0]["commands"].as_array().unwrap().len(), 1);
        let interrupted = report_for_log("stoop: lookup timed out; running without a proof\n");
        assert_eq!(interrupted["jobs"][0]["coverage"], "partial");
        assert_eq!(interrupted["savings"]["unknown"], 1);
    }

    #[test]
    fn cancellation_coverage_binds_to_this_attempt_even_on_reruns() {
        let mut raw = json!({"id":8,"name":"check","status":"completed","conclusion":"cancelled",
            "run_attempt":2,"runner_id":0,"runner_group_id":0,"runner_name":"","runner_group_name":"",
            "steps":[],"started_at":"2026-01-01T00:00:00Z","completed_at":"2026-01-01T00:01:00Z"});
        let (job, _) = build_job(&raw, None, None, None);
        assert_eq!(job["coverage"], "not-run");
        assert!(job["seconds"].is_null());
        raw["runner_name"] = json!("assigned");
        assert_eq!(
            build_job(&raw, None, None, None).0["coverage"],
            "unavailable"
        );
    }

    #[test]
    fn interrupted_jobs_keep_finished_command_clocks_but_not_an_unfinished_skip() {
        let log = concat!(
            "stoop: run measured: no pass\n",
            "stoop: ci-time-v3 {\"key\":\"measured\",\"decision\":\"run\",\"full_ms\":18,\"work_ms\":18}\n",
            "stoop: skip done: unchanged (1ms)\n",
            "stoop: ci-time-v3 {\"key\":\"done\",\"decision\":\"skip\",\"full_ms\":32,\"work_ms\":0}\n",
            "stoop: skip interrupted: unchanged (2ms); the recorded run took 99ms\n",
        );
        for status in ["cancelled", "timed_out"] {
            let raw = json!({"id":1,"name":"Test","status":"completed","conclusion":status,"runner_id":77});
            let (job, _) = build_job(
                &raw,
                Some(parse_log(log.as_bytes(), "example/project")),
                None,
                None,
            );
            let mut data = json!({"repo":"example/project","runs":[{
                "id":8, "attempt":1, "conclusion": "cancelled",
                "jobs":[job], "plan":{"state":"unknown","entries":[]}
            }]});
            for _ in 0..2 {
                crate::report::savings::normalize(&mut data).unwrap();
                let run = &data["runs"][0];
                let job = &run["jobs"][0];
                assert_eq!(job["coverage"], "partial");
                assert!(job["warnings"].to_string().contains("interrupted"));
                assert_eq!(job["totals"]["skipped"], 1);
                assert!(job["totals"]["command_ms"].is_null());
                let row = job["commands"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["key"] == "interrupted")
                    .unwrap();
                assert!(row.get("without_ms").is_none());
                assert!(row["ms"].is_null());
                assert_eq!(run["savings"]["unknown"], 1);
                assert_eq!(run["savings"]["post_launch_ms"], 32);
                assert_eq!(
                    run["comparison"],
                    json!({
                        "matched":2,"unmatched":1,"without_ms":50,"with_ms":18
                    })
                );
            }
            let (empty, _) = build_job(&raw, Some(Evidence::default()), None, None);
            assert_eq!(empty["coverage"], "partial");
            assert!(empty["totals"].is_null());
        }
    }

    #[test]
    fn missing_totals_do_not_promote_a_prior_into_a_completed_skip() {
        let run =
            report_for_log("stoop: skip cached: unchanged (4ms); the recorded run took 81ms\n");
        let job = &run["jobs"][0];
        assert_eq!(job["coverage"], "partial");
        assert!(job["totals"].is_null());
        assert_eq!(job["commands"][0]["prior_ms"], 81);
        assert!(job["commands"][0].get("without_ms").is_none());
        assert_eq!(run["savings"]["post_launch_ms"], 0);
        assert_eq!(run["comparison"]["unmatched"], 1);
        assert!(!job["warnings"].to_string().contains("interrupted"));
    }

    #[test]
    fn cache_post_step_is_not_a_damaged_savings_record() {
        let mut t = untraced_totals(0);
        t["untraced"] = json!(0);
        t["skipped"] = json!(1);
        let log = format!("stoop: skip verify: 8 inputs unchanged since Tuesday (9ms)\n\
            stoop: ci-time-v3 {{\"key\":\"verify\",\"decision\":\"skip\",\"full_ms\":80,\"work_ms\":0}}\n\
            stoop: totals {t}\n");
        let good = report_for_log(&format!("{log}stoop: saved .stoop as ci-cache-12\n"));
        assert_eq!(good["jobs"][0]["coverage"], "complete");
        assert_eq!(good["jobs"][0]["commands"][0]["reason"], "proved");
        assert_eq!(good["savings"]["realized_ms"], 80);
        let bad = report_for_log(&format!("{log}stoop: saved 0:00.011 for verify as bad\n"));
        assert_eq!(bad["jobs"][0]["coverage"], "partial");
    }

    #[test]
    fn failed_legacy_deadline_keeps_the_failure_and_zero_savings() {
        let mut t = untraced_totals(143);
        t["untraced"] = json!(0);
        t["failed"] = json!(1);
        let result = fallback_report(DEADLINE, &t);
        assert_eq!(result["jobs"][0]["coverage"], "complete");
        assert_eq!(result["jobs"][0]["totals"]["failed"], 1);
        assert_eq!(result["comparison"]["with_ms"], 143);
        assert_eq!(result["savings"]["realized_ms"], 0);
        assert_eq!(fallback_report(V3, &t)["jobs"][0]["coverage"], "partial");
    }

    #[test]
    fn completed_peer_handoff_has_one_clock_even_when_it_saves_nothing() {
        let mut t = untraced_totals(123);
        t["untraced"] = json!(0);
        t["exited_early"] = json!(1);
        let start = "stoop: run check: no proof yet\n";
        let skip = "stoop: skip check: inputs unchanged (12ms)\n";
        let replay = "stoop: replaying the log recorded 3s ago\n";
        let exit = "stoop: exited early: a peer passed check\n";
        let clock = "stoop: ci-time-v3 {\"key\":\"check\",\"decision\":\"early\",\"full_ms\":123,\"work_ms\":123}\n";
        let log = format!("{start}{skip}{replay}{exit}{clock}");
        let result = fallback_report(&log, &t);
        assert_eq!(
            result["comparison"],
            json!({"matched":1,"unmatched":0,"without_ms":123,"with_ms":123})
        );
        assert_eq!(result["jobs"][0]["commands"][0]["decision"], "early");
        assert_eq!(result["savings"]["realized_ms"], 0);
        assert_eq!(result["savings"]["unknown"], 0);

        let faster = log.replace("\"full_ms\":123", "\"full_ms\":200");
        let mut mixed = t.clone();
        mixed["commands"] = json!(2);
        mixed["skipped"] = json!(1);
        let other = "stoop: skip other: unchanged (1ms)\nstoop: ci-time-v3 {\"key\":\"other\",\"decision\":\"skip\",\"full_ms\":10,\"work_ms\":0}\n";
        let both = fallback_report(&format!("{other}{faster}"), &mixed);
        assert_eq!(both["comparison"]["matched"], 2);
        assert_eq!(both["savings"]["realized_ms"], 87);

        for bad in [
            format!("{skip}{start}{exit}{clock}"),
            format!("{start}{skip}{clock}{exit}"),
            format!("{start}{skip}{clock}"),
            format!("{start}{start}{exit}{clock}"),
            format!("{log}{clock}"),
            format!("{log}{exit}"),
            format!("{start}{log}"),
            log.replace("\"work_ms\":123", "\"work_ms\":120"),
            log.replace("\"decision\":\"early\"", "\"decision\":\"skip\""),
            log.replace("\"key\":\"check\"", "\"key\":\"other\""),
        ] {
            assert_eq!(
                fallback_report(&bad, &t)["comparison"]["matched"],
                0,
                "{bad}"
            );
        }
        for field in [
            "commands",
            "exited_early",
            "skipped",
            "recorded",
            "untraced",
        ] {
            let mut wrong = t.clone();
            wrong[field] = json!(2);
            assert_eq!(fallback_report(&log, &wrong)["comparison"]["matched"], 0);
        }
        assert_eq!(report_for_log(&log)["comparison"]["matched"], 0);
    }

    #[test]
    fn one_restarted_peer_handoff_is_one_measured_run() {
        let mut t = untraced_totals(18);
        t["untraced"] = json!(0);
        t["recorded"] = json!(1);
        let clock = V1.replace(":12", ":18");
        let log = format!(
            "stoop: run test/abc-1: pass store unavailable\n\
            stoop: run test/abc-1: inputs changed during peer handoff\n{clock}{V3}"
        );
        let good = fallback_report(&log, &t);
        assert_eq!(good["comparison"]["matched"], 1);
        assert_eq!(good["comparison"]["with_ms"], 13);
        assert_eq!(good["savings"]["realized_ms"], 0);
        for ambiguous in [
            log.replace("inputs changed during peer handoff", "different input"),
            format!("{log}{V3}"),
            log.replace(":18", ":11"),
            log.replace(
                "stoop: run test/abc-1: pass",
                "stoop: skip test/abc-1: pass",
            ),
        ] {
            assert_eq!(fallback_report(&ambiguous, &t)["comparison"]["matched"], 0);
        }
    }

    #[test]
    fn a_repeated_unavailable_lookup_requires_one_bound_pass_and_both_clocks() {
        let mut totals = untraced_totals(18);
        totals["untraced"] = json!(0);
        totals["recorded"] = json!(1);
        let start = "stoop: run test/abc-1: pass store unavailable\n";
        let receipt = format!(
            "stoop: ci-pass-v1 test {} test/abc-1 p-{}\n",
            "a".repeat(40),
            "b".repeat(32)
        );
        let clock = V1.replace(":12", ":18");
        let log = format!("{start}{start}{receipt}{clock}{V3}");
        let result = fallback_report(&log, &totals);
        assert_eq!(result["comparison"]["matched"], 1);
        assert_eq!(result["comparison"]["with_ms"], 13);
        assert_eq!(result["comparison"]["without_ms"], 13);
        assert_eq!(result["savings"]["realized_ms"], 0);
        for invalid in [
            log.replace(&receipt, ""),
            log.replace(&receipt, &receipt.replace("test/abc-1", "test/wrong")),
            format!("{log}{receipt}"),
            format!("{start}{receipt}{start}{clock}{V3}"),
            format!("{start}{start}{clock}{V3}{receipt}"),
            log.replacen("pass store unavailable", "different input", 1),
            log.replace(":13", ":18"),
            log.replace(":18", ":19"),
        ] {
            assert_eq!(
                fallback_report(&invalid, &totals)["comparison"]["matched"],
                0
            );
        }
    }

    #[test]
    fn missing_or_ambiguous_clocks_leave_untraced_work_unknown() {
        let totals = untraced_totals(12);
        for log in [
            String::new(),
            V1.into(),
            "stoop: lookup timed out; running without a proof\n".into(),
            DEADLINE.replace("(30s)", "(0s)"),
            DEADLINE.replace("(30s)", "(+1s)"),
            DEADLINE.replace("(30s)", "(18446744073709551616s)"),
            DEADLINE.replace("(30s)", "(1m)"),
            DEADLINE.replace("test/abc-1", "not a key"),
            DEADLINE.replace("running it plainly", "would run it plainly"),
            DEADLINE.replace("plainly", "plainly extra"),
            format!("{DEADLINE}{DEADLINE}"),
            format!("{DEADLINE}{V1}"),
            format!("{DEADLINE}{V3}{V3}"),
            format!("{DEADLINE}{}", V3.replace("test/abc-1", "other")),
            format!("{DEADLINE}stoop: ci-time-v3 broken\n"),
            format!("{DEADLINE}stoop: ci-time-v3\n"),
            format!("{DEADLINE}stoop: recorded 3 inputs for other\n"),
            format!("{DEADLINE}stoop: totals {totals}\n"),
            format!("{DEADLINE}stoop: lookup timed out; running without a proof\n"),
            format!("{V3}{V1}{V1}"),
            format!("{V3}{}", V3.replace("test/abc-1", "other")),
            format!("{}{V3}", V3.trim_end()),
            format!("{V3}stoop: ci-time-v1 [\"test/abc-1\",12]\n"),
            format!("{V3}{}", V1.replace("test/abc-1", "other")),
            format!("{V3}stoop: ci-time-v2 {{\"key\":\"test/abc-1\",\"decision\":\"early\"}}\n"),
            format!(
                "{V3}stoop: saved 0:00.009 for test/abc-1 (0:00.012 recorded, 0:00.003 spent)\n"
            ),
            format!("{V3}stoop: replaying the log recorded yesterday\n"),
            V3.replace("\"work_ms\":13", "\"work_ms\":12"),
            V3.replace("13", "4320000000001"),
            V3.replace("run", "early"),
            V3.replace("run", "skip")
                .replace("\"work_ms\":13", "\"work_ms\":0"),
        ] {
            let run = fallback_report(&log, &totals);
            assert_eq!(run["jobs"][0]["coverage"], "partial", "{log}");
            assert_eq!(run["jobs"][0]["commands"], json!([]), "{log}");
            assert_eq!(run["comparison"]["unmatched"], 1, "{log}");
            assert_eq!(run["savings"]["unknown"], 1, "{log}");
            assert_eq!(run["savings"]["realized_ms"], 0, "{log}");
        }
    }

    #[test]
    fn recovery_requires_one_consistent_ledger_and_no_excess_commands() {
        for log in [DEADLINE, V3] {
            let missing = report_for_log(log);
            assert_eq!(missing["jobs"][0]["commands"], json!([]));
            assert_eq!(missing["jobs"][0]["coverage"], "partial");
            assert_eq!(missing["savings"]["unknown"], 1);
            assert_eq!(missing["comparison"]["matched"], 0);
            for (field, value) in [
                ("commands", json!(2)),
                ("untraced", json!(0)),
                ("skipped", json!(1)),
                ("skipped_shared", json!(1)),
                ("would_exit_early", json!(1)),
                ("recorded", json!(1)),
                ("failed", json!(1)),
                ("would_skip", json!(1)),
                ("exited_early", json!(1)),
                ("plain", json!(1)),
                ("off", json!(1)),
                ("saved_ms", json!(1)),
                ("command_ms", json!(MAX_COMPARISON_MS + 1)),
                ("command_ms", Value::Null),
            ] {
                let mut totals = untraced_totals(12);
                totals[field] = value;
                let run = fallback_report(log, &totals);
                assert_eq!(run["jobs"][0]["commands"], json!([]), "{field}: {log}");
                assert_eq!(run["comparison"]["matched"], 0, "{field}: {log}");
            }
            let mut totals = untraced_totals(12);
            totals["commands"] = json!(2);
            totals["recorded"] = json!(1);
            let marked = format!("{log}stoop: run other: no pass\n");
            let job = &fallback_report(&marked, &untraced_totals(12))["jobs"][0];
            assert_eq!(job["commands"].as_array().unwrap().len(), 1);
            assert_eq!(job["commands"][0]["key"], "other");
            let repeated = format!("{marked}stoop: run other: changed\n");
            assert_eq!(
                fallback_report(&repeated, &totals)["comparison"]["matched"],
                0
            );
            let conflict = format!("{log}stoop: skip test/abc-1: unchanged\n");
            let run = fallback_report(&conflict, &totals);
            assert_eq!(run["jobs"][0]["commands"][0]["decision"], "skip");
            assert_eq!(run["comparison"]["matched"], 0);
        }
    }

    #[test]
    fn redacts_reasons_and_preserves_ambiguous_timings() {
        let log = b"2024-01-01T00:00:00Z stoop: run a-11: changed /private/secret\n2024-01-01T00:00:01Z stoop: run b-22: no pass\n2024-01-01T00:00:02Z stoop: totals {\"commands\":2,\"ran\":2,\"skipped\":0,\"command_ms\":500}\n";
        let e = parse_log(log, "example/project");
        let s = serde_json::to_string(&e.commands).unwrap();
        assert!(!s.contains("private"));
        assert!(e.commands.iter().all(|c| c["ms"].is_null()));
    }
    #[test]
    fn rate_limited_lookups_are_counted_as_unavailable() {
        for detail in [
            "hosted pass service unavailable: rate limited",
            "hosted pass service unavailable: rate limited earlier in this plan",
        ] {
            assert_eq!(reason(detail), "proof unavailable");
        }
    }

    #[test]
    fn plan_receipts_are_sanitized_and_shadow_is_retained() {
        let l = b"stoop: ci-plan-v1 {\"what_if\":true,\"entry\":{\"job\":\"test\",\"name\":\"test\",\"key\":\"job-1\",\"decision\":\"run\",\"would_skip\":true,\"reason\":\"changed /private\",\"log\":\"https://evil.example/token\"}}\n";
        let e = parse_log(l, "example/project");
        assert!(e.modes.contains(&true));
        assert_eq!(e.plan[0]["reason"], "changed input");
        assert!(e.plan[0]["log"].is_null());
    }
    #[test]
    fn planner_reuse_keeps_only_valid_omission_or_shadow_evidence() {
        let base = json!({"job":"test","name":"Test","key":"job-1",
            "decision":"skip","would_skip":true,"reason":"proved",
            "log":"https://github.com/example/project/actions/runs/12/job/34",
            "commands":[{"key":"first","ms":20},{"key":"second","ms":30}],
            "reused":["9/1","9/1"]});
        let parsed = plan_entry(&base, "example/project", false).unwrap();
        assert_eq!(parsed["reused"], json!(["9/1", "9/1"]));
        assert_eq!(parsed["commands"].as_array().unwrap().len(), 2);
        assert_eq!(parsed["log"], base["log"]);
        let mut partial = base.clone();
        partial["reused"] = json!(["9/1"]);
        assert!(plan_entry(&partial, "example/project", false).is_some());
        let mut excess = base.clone();
        excess["reused"] = json!(["9/1", "9/1", "9/1"]);
        assert!(plan_entry(&excess, "example/project", false).is_none());
        for commands in [Value::Null, json!([])] {
            let mut missing = base.clone();
            missing["commands"] = commands;
            assert!(plan_entry(&missing, "example/project", false).is_none());
        }
        let mut missing = base.clone();
        missing.as_object_mut().unwrap().remove("commands");
        assert!(plan_entry(&missing, "example/project", false).is_none());
        let mut shadow = base.clone();
        shadow["decision"] = json!("run");
        assert!(plan_entry(&shadow, "example/project", true).is_some());
        assert!(plan_entry(&shadow, "example/project", false).is_none());
        for reused in [
            json!([]),
            json!(["01/1"]),
            json!(["9/1", "0/1"]),
            json!(null),
        ] {
            let mut bad = base.clone();
            bad["reused"] = reused;
            assert!(plan_entry(&bad, "example/project", false).is_none());
        }
        for log in [
            "https://evil.example/actions/runs/12/job/34",
            "https://github.com/example/project/actions/runs/12/job/34?x=1",
            "https://github.com/example/project/actions/runs/012/job/34",
        ] {
            let mut bad = base.clone();
            bad["log"] = json!(log);
            assert!(plan_entry(&bad, "example/project", false).is_none());
        }
        let mut run = base.clone();
        run["decision"] = json!("run");
        run["would_skip"] = json!(false);
        assert!(plan_entry(&run, "example/project", false).is_none());
        run.as_object_mut().unwrap().remove("reused");
        run.as_object_mut().unwrap().remove("commands");
        run["reason"] = json!("changed input");
        run["log"] = Value::Null;
        let text = format!(
            "stoop: ci-plan-v1 {}\n",
            json!({"what_if":false,"entries":[base, run]})
        );
        let evidence = parse_log(text.as_bytes(), "example/project");
        assert!(!evidence.malformed);
        assert_eq!(evidence.plan.len(), 2);
        assert_eq!(evidence.plan[0]["reused"], json!(["9/1", "9/1"]));
        assert!(evidence.plan[1].get("reused").is_none());
    }

    #[test]
    fn planner_prices_accept_only_an_allowlisted_declared_class() {
        let mut entry = json!({"job":"unit","name":"Unit","key":"job-1","decision":"skip",
            "would_skip":true,"reason":"proved","runner_class":"github-linux-x64",
            "labels":["custom-pool"],"runner_name":"custom-pool"});
        for (input, expected) in [
            (None, None),
            (Some("custom-pool"), None),
            (
                Some("namespace-linux-amd64-8x16"),
                Some("namespace-linux-amd64-8x16"),
            ),
        ] {
            if let Some(input) = input {
                entry["declared_runner_class"] = json!(input);
            }
            let line = format!(
                "stoop: ci-plan-v1 {}\n",
                json!({"what_if":false,"entry":entry})
            );
            let evidence = parse_log(line.as_bytes(), "example/project");
            let parsed = &evidence.plan[0];
            assert_eq!(parsed["declared_runner_class"], json!(expected));
            assert!(parsed.get("runner_class").is_none());
            assert!(!parsed.to_string().contains("custom-pool"));
        }
    }

    #[test]
    fn multiple_command_receipts_reconcile_only_unambiguous_remainder() {
        let l = b"stoop: run first-1: no pass\nstoop: run second-2: changed input\nstoop: ci-time-v1 {\"key\":\"first-1\",\"ms\":12}\nstoop: totals {\"commands\":2,\"skipped\":0,\"exited_early\":0,\"untraced\":0,\"plain\":0,\"off\":0,\"ran\":0,\"recorded\":2,\"command_ms\":42}\n";
        let e = parse_log(l, "example/project");
        assert_eq!(e.commands[0]["ms"], 12);
        assert_eq!(e.commands[0]["source"], "measured");
        assert_eq!(e.commands[1]["ms"], 30);
        assert_eq!(e.commands[1]["source"], "derived");
        let l = b"stoop: run first-1: no pass\nstoop: run first-1: no pass\nstoop: ci-time-v1 {\"key\":\"first-1\",\"ms\":12}\nstoop: totals {\"commands\":2,\"skipped\":0,\"exited_early\":0,\"untraced\":0,\"plain\":0,\"off\":0,\"ran\":0,\"recorded\":2,\"command_ms\":42}\n";
        let e = parse_log(l, "example/project");
        assert!(e.commands[0]["ms"].is_null());
    }
    #[test]
    fn extracts_primary_checkout_ansi_version_and_keyed_events() {
        let l = b"2024-01-01T00:00:00.123Z \x1b[36m[command]/usr/bin/git log -1 --format=%H\x1b[0m\n2024-01-01T00:00:01.000Z 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'\n2024-01-01T00:00:02.000Z [command]/usr/bin/git log -1 --format=%H\n2024-01-01T00:00:03.000Z bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n2024-01-01T00:00:04.000Z stoop: 0.17.1 (linux), mode on, reader role, store cold\nstoop: skip check-1: 1 inputs unchanged since yesterday (8ms)\nstoop: replaying the log recorded yesterday\nstoop: shared a pass for check-1 (published)\n";
        let e = parse_log(l, "example/project");
        assert_eq!(
            e.checkout.as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(e.version.as_deref(), Some("0.17.1"));
        assert_eq!(e.commands[0]["replay"], true);
        assert_eq!(e.commands[0]["shared"], true);
    }
    #[test]
    fn totals_job_maps_matrix_family_and_guards_not_double_counted() {
        let l = b"stoop: skip check-1: 1 inputs unchanged since yesterday (1ms)\nstoop: guard-refusals {\"scopes\":[{\"counts\":{\"tracked-input/env-file\":2,\"tracked-input/secret.txt\":1}}]}\nstoop: totals {\"job\":\"test\",\"commands\":1,\"skipped\":1,\"ran\":0,\"recorded\":0,\"failed\":0,\"exited_early\":0,\"command_ms\":0,\"saved_ms\":0,\"lookup_ms\":1,\"would_skip\":0,\"would_skip_failed\":0,\"untraced\":0,\"plain\":0,\"off\":0,\"guard_refused\":{\"tracked-input/env-file\":2}}\n";
        let e = parse_log(l, "example/project");
        let wf = BTreeMap::from([(
            "test".to_string(),
            ("Test matrix".to_string(), vec!["prepare".to_string()]),
        )]);
        let (j, _) = build_job(
            &json!({"id":1,"name":"Test (linux)","conclusion":"success"}),
            Some(e),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            Some(&wf),
        );
        assert_eq!(j["family"], "test");
        assert_eq!(j["needs"], json!(["prepare"]));
        assert_eq!(j["guards"]["tracked-input/env-file"], 2);
        assert!(j["guards"].get("tracked-input/secret.txt").is_none());
        assert!(j["commands"][0]["guard"].is_null());
    }
    #[test]
    fn totals_with_nested_guards_and_trailing_diagnostics() {
        let l = b"stoop: run unit-1: no pass\nstoop: totals {\"commands\":1,\"ran\":0,\"recorded\":1,\"skipped\":0,\"exited_early\":0,\"untraced\":0,\"plain\":0,\"off\":0,\"command_ms\":42,\"guard_refused\":{\"tracked-input/credentials-name\":1},\"guard_refused_commands\":1}stoop: unrelated diagnostic {text}\n";
        let e = parse_log(l, "example/project");
        assert_eq!(e.totals.as_ref().unwrap()["commands"], 1);
        assert_eq!(e.commands[0]["ms"], 42);
        assert_eq!(e.guards["tracked-input/credentials-name"], 1);
        assert_eq!(e.commands[0]["guard"], "tracked-input/credentials-name");
        let ambiguous = String::from_utf8_lossy(l)
            .replace("\"commands\":1", "\"commands\":2")
            .replace(
                "stoop: totals",
                "stoop: run unit-2: changed input\nstoop: totals",
            );
        let e = parse_log(ambiguous.as_bytes(), "example/project");
        assert_eq!(e.commands.len(), 2);
        assert!(e.commands.iter().all(|c| c["guard"].is_null()));
        assert!(leading_json("{\"commands\":1,\"guard_refused\":{\"tracked-input/env-file\":1,\"tracked-input/env-file\":2}}suffix").is_none());
        assert!(leading_json("{\"commands\":1,\"commands\":2}suffix").is_none());
    }
    #[test]
    fn checkout_ignores_untracked_baseline_but_rejects_real_conflicts() {
        let sha_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let sha_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let tracked = parse_log(
            format!("[command]git log -1 --format=%H\n{sha_a}\nstoop: run check-1: no pass\n")
                .as_bytes(),
            "example/project",
        );
        let unrelated = parse_log(
            format!("[command]git log -1 --format=%H\n{sha_b}\n").as_bytes(),
            "example/project",
        );
        let marker = parse_log(
            format!("CI context checker checkout: {sha_b}; tested checkout: {sha_a}\n").as_bytes(),
            "example/project",
        );
        let (checkout, conflict, tracked_only) =
            observed_checkout(&[Some(tracked), Some(unrelated), Some(marker)]);
        assert_eq!(checkout.as_deref(), Some(sha_a));
        assert!(!conflict);
        assert!(!tracked_only);
        let tracked = parse_log(
            format!("[command]git log -1 --format=%H\n{sha_a}\nstoop: run check-1: no pass\n")
                .as_bytes(),
            "example/project",
        );
        let other = parse_log(
            format!("[command]git log -1 --format=%H\n{sha_b}\nstoop: run check-2: no pass\n")
                .as_bytes(),
            "example/project",
        );
        let (checkout, conflict, _) = observed_checkout(&[Some(tracked), Some(other)]);
        assert!(checkout.is_none());
        assert!(conflict);
    }
    #[test]
    fn tracked_gate_requires_both_checkouts_before_discarding_its_baseline() {
        let base = "b".repeat(40);
        let head = "a".repeat(40);
        let other = "c".repeat(40);
        let check = |checker: &str, second: &str| {
            let log = format!(
                "[command]git log -1 --format=%H\n{base}\n\
                 [command]git log -1 --format=%H\n{second}\n\
                 CI context checker checkout: {checker}; tested checkout: {head}\n\
                 stoop: run full check-1 (always)\nstoop: totals {{\"commands\":1}}\n"
            );
            observed_checkout(&[Some(parse_log(log.as_bytes(), "example/project"))])
        };
        assert_eq!(check(&base, &head), (Some(head.clone()), false, false));
        assert_eq!(check(&base, &other), (None, true, false));
        assert_eq!(check(&other, &head), (None, true, false));
    }
    #[test]
    fn precise_single_command_and_timestamps() {
        let l = b"stoop: run key-1: no pass\nstoop: totals {\"commands\":1,\"ran\":0,\"recorded\":1,\"skipped\":0,\"exited_early\":0,\"untraced\":0,\"plain\":0,\"off\":0,\"command_ms\":42}\n";
        let e = parse_log(l, "example/project");
        assert_eq!(e.commands[0]["ms"], 42);
        assert_eq!(e.commands[0]["source"], "measured");
        assert_eq!(
            utc("2024-01-01T00:00:01Z").unwrap() - utc("2024-01-01T00:00:00Z").unwrap(),
            1
        );
        assert!(utc("2023-02-29T00:00:00Z").is_none());
    }
}

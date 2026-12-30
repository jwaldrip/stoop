//! Job reports. With `STOOP_HISTORY=private|public`, each command sends the job's totals so far
//! to the Stoop report service. A GitHub job publishes through `ci-report` instead. No pass key
//! is involved, and nothing here fails a command.

use super::send::{self, Response};
use crate::hosted::{Provider, REPORT_AUDIENCE};
use crate::run::{env_str, safe};
use crate::summary::JobTotals;
use serde::Serialize;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

const POST_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Serialize)]
struct Report<'a> {
    v: u8,
    mode: &'a str,
    seq: u64,
    shard: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha: Option<String>,
    totals: JobTotals,
}

/// What this job was already told, and whether the service will never take its report.
struct Job<'a> {
    directory: &'a Path,
    quiet: bool,
}

impl Job<'_> {
    /// Create a marker file; `false` when it was already there.
    fn mark(&self, name: &str) -> bool {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.directory.join(name))
            .map_or_else(
                |error| error.kind() != std::io::ErrorKind::AlreadyExists,
                |_| true,
            )
    }

    /// One line per message per job, however many commands meet it.
    fn say(&self, message: &str) {
        let name = format!(
            "history-said-{}",
            &blake3::hash(message.as_bytes()).to_hex()[..16]
        );
        if !self.quiet && self.mark(&name) {
            eprintln!("stoop: {}", safe(message));
        }
    }
}

pub(crate) fn publish(quiet: bool) {
    let Some(mode) = env_str("STOOP_HISTORY").filter(|mode| !mode.is_empty()) else {
        return;
    };
    // Outside CI there is no job to report.
    let Some(provider) = crate::hosted::provider() else {
        return;
    };
    let Some(directory) = crate::ledger::directory() else {
        return;
    };
    let totals = crate::summary::job_totals();
    if totals.commands == 0 {
        return;
    }
    let job = Job {
        directory: &directory,
        quiet,
    };
    if !matches!(mode.as_str(), "private" | "public") {
        return job.say("job history off: STOOP_HISTORY must be private or public");
    }
    if provider == Provider::GitHub {
        return job.say("job history off: GitHub jobs publish with jwaldrip/stoop/ci-report");
    }
    let refused = directory.join(format!("history-off-{mode}"));
    if refused.exists() {
        return;
    }
    let (url, loopback) = match env_str("STOOP_TEST_HISTORY_URL").filter(|_| cfg!(debug_assertions))
    {
        Some(url) => match send::valid_url(&url) {
            Some(loopback) => (url, loopback),
            None => return,
        },
        None => (REPORT_AUDIENCE.to_owned(), false),
    };
    let token = match crate::hosted::job_token(REPORT_AUDIENCE) {
        Ok(token) => token,
        Err(reason) => return job.say(&format!("job history not published: {reason}")),
    };
    let report = Report {
        v: 1,
        mode: &mode,
        // The ledger only grows, so more commands always means newer totals.
        seq: totals.commands,
        // CircleCI's parallel nodes share one job ID.
        shard: (provider == Provider::CircleCi)
            .then(|| env_str("CIRCLE_NODE_INDEX"))
            .flatten()
            .and_then(|index| index.parse().ok())
            .unwrap_or(0),
        source: (provider == Provider::Buildkite)
            .then(|| env_str("BUILDKITE_REPO"))
            .flatten()
            .map(|remote| crate::hosted::repository_path(&remote)),
        // Only CircleCI's token names no commit.
        sha: (provider == Provider::CircleCi)
            .then(|| env_str("CIRCLE_SHA1"))
            .flatten()
            .filter(|sha| {
                sha.len() == 40 && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            }),
        totals,
    };
    let body = serde_json::to_string(&report).expect("a job report serializes");
    let (response, answer) =
        send::post_for_body(&url, loopback, &body, &token, Instant::now() + POST_TIMEOUT);
    let field = |name: &str| {
        serde_json::from_slice::<serde_json::Value>(&answer)
            .ok()?
            .get(name)?
            .as_str()
            .map(str::to_owned)
    };
    // A refusal stands for the whole job; do not ask again after every command.
    let permanent = matches!(response, Response::Http(400 | 401 | 403 | 410 | 422));
    let reason = match response {
        Response::Http(200) => {
            if let Some(url) =
                field("url").filter(|url| url.starts_with("https://reports.stoop.build/"))
            {
                job.say(&format!("job history: {url}"));
            }
            return;
        }
        Response::Http(403) => match field("refusal").as_deref() {
            Some("untrusted") => "the report service does not trust this job".to_owned(),
            Some("tenant") => "this project is not admitted to the report service".to_owned(),
            Some("visibility") => {
                "public history needs a project the job token calls public".to_owned()
            }
            Some("source") => "the report service refused this repository".to_owned(),
            _ => "the report service refused this job".to_owned(),
        },
        Response::Http(410) => "job reports are off at the report service".to_owned(),
        Response::Http(401) => "the report service refused the job token".to_owned(),
        other => other.reason(),
    };
    if permanent {
        job.mark(&format!("history-off-{mode}"));
    }
    job.say(&format!("job history not published: {reason}"));
}

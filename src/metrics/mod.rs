pub(crate) mod badge;
pub(crate) mod exclusion;
pub(crate) mod format;
#[cfg(any(unix, test))]
pub(crate) mod identity;
#[cfg(unix)]
mod job;
pub(crate) mod measure;
pub(crate) mod place;
#[cfg(unix)]
pub(crate) mod send;
pub(crate) mod stats;

use crate::run::{Decision, Outcome};
use measure::{Contribution, Measure};
use std::ffi::OsString;
use std::io::Write;
use std::path::Path;
use std::time::Instant;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Disabled,
    Off,
    On,
    End,
}

fn default_mode() -> Mode {
    if place::place() == place::Place::GitHubActions
        && std::env::var("GITHUB_SERVER_URL").is_ok_and(|url| {
            url.trim_end_matches('/')
                .eq_ignore_ascii_case("https://github.com")
        })
    {
        Mode::End
    } else {
        Mode::Disabled
    }
}

fn mode(warn: bool) -> Mode {
    if crate::run::env_switch("DO_NOT_TRACK", true) {
        return Mode::Off;
    }
    let Some(value) = std::env::var_os("STOOP_REPORT") else {
        return default_mode();
    };
    let Some(value) = value.to_str() else {
        if warn {
            eprintln!("stoop: metrics: unrecognized STOOP_REPORT; reporting is off");
        }
        return Mode::Off;
    };
    let value = value.trim();
    if ["", "0", "false", "no", "off"]
        .iter()
        .any(|off| value.eq_ignore_ascii_case(off))
    {
        Mode::Off
    } else if ["1", "true", "yes", "on"]
        .iter()
        .any(|on| value.eq_ignore_ascii_case(on))
    {
        Mode::On
    } else if value.eq_ignore_ascii_case("end") {
        Mode::End
    } else {
        if warn {
            eprintln!("stoop: metrics: unrecognized STOOP_REPORT; reporting is off");
        }
        Mode::Off
    }
}

fn eligible(mode: Mode) -> bool {
    match place::place() {
        place::Place::GitHubActions => true,
        place::Place::OtherCi(name) if matches!(mode, Mode::On | Mode::End) => {
            eprintln!("stoop: metrics: not sent: {name} is set");
            false
        }
        place::Place::Elevated(name) if matches!(mode, Mode::On | Mode::End) => {
            eprintln!("stoop: metrics: not sent: stoop is running for another user ({name})");
            false
        }
        _ => false,
    }
}

#[cfg(unix)]
pub(crate) fn observe_opt_out(args: &[OsString]) {
    if args.first().is_some_and(|arg| arg == "mcp") {
        return;
    }
    if args.first().is_some_and(|arg| arg == "explain")
        && args
            .iter()
            .skip(1)
            .take_while(|arg| *arg != "--")
            .any(|arg| arg == "--no-metrics")
    {
        return;
    }
    if mode(false) == Mode::Off && eligible(Mode::Off) {
        set_off();
    }
}

#[cfg(not(unix))]
pub(crate) fn observe_opt_out(_: &[OsString]) {}

pub(crate) fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}

// Stop after restore and replay, before any sink can add its own lock or I/O time.
pub(crate) fn settle(outcome: &Outcome, started: Instant, quiet: bool) -> Option<Contribution> {
    let spent = elapsed_ms(started);
    let contribution = settle_at(outcome, spent, (!quiet).then(std::io::stderr));
    if !quiet && crate::run::env_switch("GITHUB_ACTIONS", true) {
        write_ci_timing(std::io::stderr(), outcome, spent, contribution);
    }
    contribution
}

fn write_ci_timing(
    mut log: impl Write,
    outcome: &Outcome,
    spent: u64,
    contribution: Option<Contribution>,
) {
    let plain_ms = outcome
        .report
        .unmeasured_command_ms
        .filter(|&ms| ms <= spent);
    let decision = match (outcome.report.decision, outcome.measure) {
        (Some(Decision::Skipped), Measure::Skip { .. }) => "skip",
        (Some(Decision::ExitedEarly), Measure::Skip { .. }) => "early",
        (Some(_), Measure::Ran { .. }) => "run",
        (Some(_), Measure::None) if plain_ms.is_some() => "run",
        _ => return,
    };
    // v1 uses the ledger clock. v3 measures only the command, even when a
    // lookup deadline left the invocation outside the metrics counters.
    if decision == "run" {
        let timing = serde_json::json!({
            "key": crate::run::safe(&outcome.key),
            "ms": outcome.report.command_ms,
        });
        let _ = writeln!(log, "stoop: ci-time-v1 {timing}");
    }
    if let Some(work_ms) = contribution.and_then(|c| c.work_ms).or(plain_ms) {
        write_command_timing(
            log,
            &outcome.key,
            decision,
            contribution.and_then(|c| c.baseline_ms).or(plain_ms),
            work_ms,
        );
    }
}

fn write_command_timing(
    mut log: impl Write,
    key: &str,
    decision: &str,
    full_ms: Option<u64>,
    work_ms: u64,
) {
    #[derive(serde::Serialize)]
    struct Timing<'a> {
        key: String,
        decision: &'a str,
        full_ms: Option<u64>,
        work_ms: u64,
    }
    let timing = Timing {
        key: crate::run::safe(key),
        decision,
        full_ms,
        work_ms,
    };
    if let Ok(timing) = serde_json::to_string(&timing) {
        let _ = writeln!(log, "stoop: ci-time-v3 {timing}");
    }
}

fn settle_at(outcome: &Outcome, spent: u64, log: Option<impl Write>) -> Option<Contribution> {
    let mut contribution = outcome.measure.timed_contribution(spent)?;
    if matches!(outcome.report.decision, Some(Decision::ExitedEarly))
        && matches!(outcome.measure, Measure::Skip { .. })
    {
        let partial = outcome.report.command_ms;
        contribution.baseline_ms = contribution.baseline_ms.map(|full| full.max(partial));
        contribution.work_ms = contribution.baseline_ms.map(|_| partial);
    }
    if let (
        Some(mut log),
        Some(Decision::Skipped | Decision::ExitedEarly),
        Measure::Skip { duration_ms, .. },
    ) = (log, outcome.report.decision, outcome.measure)
    {
        let key = crate::run::safe(&outcome.key);
        let spent = format::Clock(spent);
        // A failed diagnostic must not turn a successful skip into a retry.
        let _ = match duration_ms {
            Some(ms) => writeln!(
                log,
                "stoop: saved {} for {key} ({} recorded, {spent} spent)",
                format::Clock(contribution.counters.saved_ms),
                format::Clock(ms)
            ),
            None => writeln!(
                log,
                "stoop: savings unknown for {key} (no recorded duration, {spent} spent)"
            ),
        };
    }
    Some(contribution)
}

pub(crate) fn note(store: &Path, contribution: Option<Contribution>) {
    stats::note(store, contribution.map(|c| c.counters));
    note_job(contribution);
}

pub(crate) fn note_job(contribution: Option<Contribution>) {
    let mode = mode(true);
    #[cfg(unix)]
    {
        if mode == Mode::Disabled || !eligible(mode) {
            return;
        }
        if mode == Mode::Off {
            return;
        }
        if !crate::overlay::available() || crate::run::env_switch("STOOP_OFF", true) {
            return;
        }
        let Some(contribution) = contribution else {
            return;
        };
        let result = update(contribution);
        if result.is_err() && crate::run::env_flag("STOOP_DEBUG") {
            eprintln!("stoop: metrics: job state unavailable");
        }
        if result.is_ok() && mode == Mode::On {
            transmit(false, false);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = contribution;
        if mode != Mode::Disabled {
            eligible(mode);
        }
    }
}

pub(crate) fn report_command(args: &[OsString]) -> i32 {
    let mut dry = false;
    let mut quiet = false;
    for arg in args {
        match arg.to_str() {
            Some("--dry-run") if !dry => dry = true,
            Some("--quiet") if !quiet => quiet = true,
            _ => {
                eprintln!("stoop: report accepts --dry-run and --quiet");
                return 2;
            }
        }
    }
    let mode = mode(true);
    if mode == Mode::Disabled {
        return 0;
    }
    if !eligible(mode) {
        if !quiet {
            eprintln!("stoop: metrics: nothing to send for this job");
        }
        return 0;
    }
    #[cfg(unix)]
    {
        if mode == Mode::Off {
            if !quiet {
                eprintln!("stoop: metrics: nothing to send for this job");
            }
        } else if dry {
            preview(quiet);
        } else {
            transmit(true, quiet);
            if mode == Mode::End {
                print_pending();
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dry;
        if !quiet {
            eprintln!("stoop: metrics: nothing to send for this job");
        }
    }
    0
}

#[cfg(unix)]
fn set_off() {
    let result = (|| {
        let directory = job::Directory::open(true)?.ok_or("missing metrics directory")?;
        directory.mark_off()?;
        let _lock = directory.lock()?;
        let mut state = match directory.read()? {
            Some(state) => state,
            None => job::State::new(identity::actions_project())?,
        };
        state.off = true;
        directory.write(&state)
    })();
    if result.is_err() && crate::run::env_flag("STOOP_DEBUG") {
        eprintln!("stoop: metrics: could not store opt-out");
    }
}

#[cfg(unix)]
fn update(contribution: Contribution) -> Result<(), &'static str> {
    let directory = job::Directory::open(true)?.ok_or("missing metrics directory")?;
    let _lock = directory.update_lock()?;
    if directory.is_off()? {
        return Ok(());
    }
    let project = identity::actions_project();
    let mut state = match directory.read()? {
        Some(state) => state,
        None => job::State::new(project.clone())?,
    };
    if state.off {
        return Ok(());
    }
    if let Some(project) = project {
        if state.project.is_empty() {
            state.project = project;
        } else if state.project != project {
            state.off = true;
            return directory.write(&state);
        }
    }
    let (previous_baseline, previous_work) = directory.timing(&state);
    let baseline = contribution.combined_baseline(previous_baseline);
    let work = contribution.combined_work(previous_work);
    let before = state.counters;
    state.counters.add(contribution.counters);
    if state.counters != before {
        state.seq = state.seq.saturating_add(1);
    }
    directory.write(&state)?;
    if let Some(baseline) = baseline {
        let _ = directory.write_timing(&state, baseline, work);
    }
    Ok(())
}

#[cfg(unix)]
const NO_TOKEN: &str = "stoop: metrics: not sent: this job has no GitHub OIDC token; a stoop-report workflow can send its stoop: metrics-v1 line (https://stoop.build/docs/privacy.html#reporter)";
#[cfg(unix)]
const HINT: &str =
    "STOOP_REPORT=off or DO_NOT_TRACK=1 stops this (https://stoop.build/docs/privacy.html)";

#[cfg(unix)]
fn preview(quiet: bool) {
    let endpoint = send::url();
    let body = (|| {
        let directory = job::Directory::open(false)?.ok_or("no metrics")?;
        let _lock = directory.lock()?;
        if directory.is_off()? {
            return Err("metrics are off");
        }
        let state = directory.read()?.ok_or("no metrics")?;
        if state.off || state.seq <= state.acked {
            return Err("no pending metrics");
        }
        let baseline = endpoint
            .as_ref()
            .filter(|(url, loopback)| url == send::DEFAULT_URL || *loopback)
            .map(|_| directory.timing(&state))
            .unwrap_or((None, None));
        state.body(baseline.0, baseline.1).ok_or("invalid metrics")
    })();
    match (body, endpoint) {
        (Ok(body), Some((url, _))) => match send::credentials() {
            Some(credentials) => match credentials.validate() {
                Ok(()) => eprintln!(
                    "stoop: metrics: would send to {url} with a GitHub OIDC token: {body}"
                ),
                Err(error) => eprintln!(
                    "stoop: metrics: not sent (OIDC token request failed: {}): {body}; {HINT}",
                    error.reason()
                ),
            },
            None => {
                set_off();
                eprintln!("{NO_TOKEN}");
            }
        },
        (Ok(_), None) => eprintln!("stoop: metrics: not sent: invalid reporting URL"),
        (Err("metrics are off"), _) => {}
        (Err(_), _) if !quiet => eprintln!("stoop: metrics: nothing to send for this job"),
        _ => {}
    }
}

#[cfg(unix)]
fn transmit(explicit: bool, quiet: bool) -> bool {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    let Some((url, loopback)) = send::url() else {
        eprintln!("stoop: metrics: not sent: invalid reporting URL");
        return false;
    };
    let result = (|| {
        let directory = job::Directory::open(false)?.ok_or("no metrics")?;
        let deadline = Instant::now() + Duration::from_millis(if explicit { 5000 } else { 2500 });
        let _send_lock = directory.send_lock()?;
        let mut retried = false;
        let mut sent = false;
        loop {
            let (body, seq, credentials) = {
                let _lock = directory.lock()?;
                if directory.is_off()? {
                    sent = true;
                    break;
                }
                let mut state = directory.read()?.ok_or("no metrics")?;
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                if state.off
                    || state.failures >= 2
                    || state.seq <= state.acked
                    || (!explicit
                        && state.attempts >= 10
                        && state.failures > 0
                        && now.saturating_sub(state.last_attempt) < 30)
                {
                    break;
                }
                let (baseline, work) = if url == send::DEFAULT_URL || loopback {
                    directory.timing(&state)
                } else {
                    (None, None)
                };
                let Some(body) = state.body(baseline, work) else {
                    break;
                };
                let Some(credentials) = send::credentials() else {
                    if !explicit || mode(false) != Mode::End {
                        state.off = true;
                        directory.mark_off()?;
                        directory.write(&state)?;
                        sent = true;
                    }
                    eprintln!("{NO_TOKEN}");
                    break;
                };
                let seq = state.seq;
                state.attempts = state.attempts.saturating_add(1);
                state.last_attempt = now;
                directory.write(&state)?;
                (body, seq, credentials)
            };
            if directory.is_off()? || Instant::now() >= deadline {
                break;
            }
            sent = true;
            let started = Instant::now();
            let attempt_deadline = deadline.min(started + Duration::from_millis(2500));
            let (response, token_failed) = match send::token(&credentials, &url, attempt_deadline) {
                Ok(token) => (
                    send::post(&url, loopback, &body, &token, attempt_deadline),
                    false,
                ),
                Err(response) => (response, true),
            };
            if !token_failed && matches!(response, send::Response::Http(400 | 410 | 413)) {
                directory.mark_off()?;
            }
            let elapsed = elapsed_ms(started);
            let (off, failures) = {
                let _lock = directory.lock()?;
                let mut state = directory.read()?.ok_or("no metrics")?;
                state.counters.overhead_ms = state.counters.overhead_ms.saturating_add(elapsed);
                match response {
                    send::Response::Http(200..=299) if !token_failed => {
                        state.acked = state.acked.max(seq);
                        state.failures = 0;
                    }
                    send::Response::Http(400 | 410 | 413) if !token_failed => state.off = true,
                    _ => state.failures = state.failures.saturating_add(1),
                }
                let values = (state.off, state.failures);
                directory.write(&state)?;
                values
            };
            match response {
                _ if token_failed => {
                    let suffix = if failures >= 2 { "; no more attempts in this job" } else { "" };
                    eprintln!("stoop: metrics: not sent (OIDC token request failed: {}): {body}; {HINT}{suffix}", response.reason());
                }
                send::Response::Http(200..=299) => eprintln!("stoop: metrics: sent to {url}: {body}; {HINT}"),
                send::Response::Http(410) => eprintln!("stoop: metrics: not sent: the collector is not accepting reports; no more attempts in this job"),
                _ => {
                    let suffix = if off || failures >= 2 { "; no more attempts in this job" } else { "" };
                    eprintln!("stoop: metrics: not sent ({}): {body}; {HINT}{suffix}", response.reason());
                }
            }
            if off || failures >= 2 || Instant::now() >= deadline {
                break;
            }
            if !matches!(response, send::Response::Http(200..=299)) {
                if !explicit
                    || retried
                    || !(response.retryable() || response == send::Response::Http(503))
                {
                    break;
                }
                retried = true;
            }
        }
        Ok::<bool, &'static str>(sent)
    })();
    if explicit && !quiet && !matches!(result, Ok(true)) {
        eprintln!("stoop: metrics: nothing to send for this job");
    }
    matches!(result, Ok(true))
}

#[cfg(unix)]
fn pending_lines(
    state: &job::State,
    timing: (Option<u64>, Option<u64>),
    timing_allowed: bool,
) -> Option<String> {
    let body = state.body(None, None)?;
    let mut lines = format!("stoop: metrics-v1 {body}\n");
    if let (true, (Some(baseline), Some(work))) = (timing_allowed, timing) {
        if let Some(timed) = state.body(Some(baseline), Some(work)) {
            if timed.ends_with(&format!(",\"baseline_ms\":{baseline},\"work_ms\":{work}}}")) {
                lines.push_str(&format!("stoop: metrics-v1-timed {timed}\n"));
            }
        }
    }
    Some(lines)
}

#[cfg(unix)]
fn print_pending() {
    let _ = (|| {
        let directory = job::Directory::open(false)?.ok_or("no metrics")?;
        let _send_lock = directory.send_lock()?;
        let _lock = directory.lock()?;
        if directory.is_off()? {
            return Ok(());
        }
        let mut state = directory.read()?.ok_or("no metrics")?;
        if state.off || state.seq <= state.acked {
            return Ok(());
        }
        let timing_allowed =
            send::url().is_some_and(|(url, loopback)| url == send::DEFAULT_URL || loopback);
        let timing = if timing_allowed {
            directory.timing(&state)
        } else {
            (None, None)
        };
        let lines = pending_lines(&state, timing, timing_allowed).ok_or("invalid metrics")?;
        state.off = true;
        directory.mark_off()?;
        directory.write(&state)?;
        print!("{lines}");
        Ok::<(), &'static str>(())
    })();
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn pending_lines_keep_the_canonical_body_and_require_complete_valid_timing() {
        let mut state: super::job::State = serde_json::from_value(serde_json::json!({
            "v": 1, "report": "0123456789abcdef0123456789abcdef",
            "project": "0".repeat(64), "seq": 1, "acked": 0, "off": false,
            "attempts": 0, "failures": 0, "last_attempt": 0,
            "counters": {"checks": 2, "skipped": 1, "skipped_unknown": 0,
                "saved_ms": 200, "overhead_ms": 5, "largest_saved_ms": 200,
                "longest_unchanged_s": 3, "inputs_checked": 4}
        }))
        .unwrap();
        let body = state.body(None, None).unwrap();
        let base = format!("stoop: metrics-v1 {body}\n");
        let timed = super::pending_lines(&state, (Some(300), Some(100)), true).unwrap();
        assert_eq!(
            timed,
            format!(
                "{base}stoop: metrics-v1-timed {},\"baseline_ms\":300,\"work_ms\":100}}\n",
                body.strip_suffix('}').unwrap()
            )
        );
        for (timing, allowed) in [
            ((None, None), true),
            ((Some(300), None), true),
            ((Some(300), Some(101)), true),
            ((Some(300), Some(100)), false),
        ] {
            assert_eq!(super::pending_lines(&state, timing, allowed).unwrap(), base);
        }
        state.counters.skipped_unknown = 1;
        state.counters.saved_ms = 0;
        state.counters.largest_saved_ms = 0;
        assert_eq!(
            super::pending_lines(&state, (Some(300), Some(100)), true)
                .unwrap()
                .lines()
                .count(),
            1
        );
    }

    use super::*;
    use crate::run::{How, Report};

    #[test]
    fn command_work_pairs_use_actual_execution_time() {
        let mut outcome = Outcome {
            status: 0,
            key: "build".into(),
            how: How::Skipped {
                proof: "proof".into(),
                restored: None,
            },
            report: Report::default(),
            measure: Measure::None,
        };
        for (decision, full, partial, spent, expected) in [
            (
                Decision::Skipped,
                Some(180_000),
                999,
                5_000,
                (Some(180_000), Some(0)),
            ),
            (
                Decision::ExitedEarly,
                Some(180_000),
                110_000,
                110_005,
                (Some(180_000), Some(110_000)),
            ),
            (
                Decision::ExitedEarly,
                Some(60_000),
                65_000,
                65_005,
                (Some(65_000), Some(65_000)),
            ),
            (Decision::ExitedEarly, None, 50, 55, (None, None)),
        ] {
            outcome.measure = Measure::Skip {
                duration_ms: full,
                age_s: 0,
                inputs: 0,
            };
            outcome.report.decision = Some(decision);
            outcome.report.command_ms = partial;
            let c = settle_at(&outcome, spent, None::<std::io::Sink>).unwrap();
            assert_eq!((c.baseline_ms, c.work_ms), expected);
        }
        outcome.measure = Measure::Ran { command_ms: 120 };
        outcome.report.decision = Some(Decision::Ran);
        let c = settle_at(&outcome, 150, None::<std::io::Sink>).unwrap();
        assert_eq!((c.baseline_ms, c.work_ms), (Some(120), Some(120)));
        outcome.measure = Measure::Overhead;
        let c = settle_at(&outcome, 150, None::<std::io::Sink>).unwrap();
        assert_eq!((c.baseline_ms, c.work_ms), (Some(0), Some(0)));

        let mut log = Vec::new();
        write_command_timing(&mut log, "build", "early", Some(180_000), 110_000);
        assert_eq!(log, b"stoop: ci-time-v3 {\"key\":\"build\",\"decision\":\"early\",\"full_ms\":180000,\"work_ms\":110000}\n");
    }

    #[test]
    fn plain_deadline_logs_bounded_command_work_without_a_contribution() {
        let mut outcome = Outcome {
            status: 0,
            key: "unit".into(),
            how: How::Untraced,
            report: Report {
                decision: Some(Decision::Untraced),
                command_ms: 12,
                unmeasured_command_ms: Some(13),
                ..Report::default()
            },
            measure: Measure::None,
        };
        let mut log = Vec::new();
        let contribution = settle_at(&outcome, 30_013, Some(&mut log));
        assert!(contribution.is_none());
        write_ci_timing(&mut log, &outcome, 30_013, contribution);
        assert_eq!(
            String::from_utf8(log).unwrap(),
            concat!(
                "stoop: ci-time-v1 {\"key\":\"unit\",\"ms\":12}\n",
                "stoop: ci-time-v3 {\"key\":\"unit\",\"decision\":\"run\",\"full_ms\":13,\"work_ms\":13}\n"
            )
        );
        for (decision, ms) in [
            (Some(Decision::Untraced), None),
            (Some(Decision::Untraced), Some(14)),
            (None, Some(13)),
        ] {
            outcome.report.decision = decision;
            outcome.report.unmeasured_command_ms = ms;
            let mut log = Vec::new();
            write_ci_timing(&mut log, &outcome, 13, None);
            assert!(log.is_empty());
        }
    }

    #[test]
    fn savings_log_and_counters_charge_the_same_elapsed_time_once() {
        let mut outcome = Outcome {
            status: 0,
            key: "build".into(),
            how: How::Skipped {
                proof: "proof".into(),
                restored: None,
            },
            report: Report::default(),
            measure: Measure::None,
        };
        let mut log = Vec::new();
        for (recorded, spent, decision, saved, overhead, expected) in [
            (
                Some(180_000),
                5_000,
                Decision::Skipped,
                175_000,
                0,
                "stoop: saved 2:55.000 for build (3:00.000 recorded, 0:05.000 spent)\n",
            ),
            (
                Some(180_000),
                110_005,
                Decision::ExitedEarly,
                69_995,
                0,
                "stoop: saved 1:09.995 for build (3:00.000 recorded, 1:50.005 spent)\n",
            ),
            (
                Some(500),
                500,
                Decision::Skipped,
                0,
                0,
                "stoop: saved 0:00.000 for build (0:00.500 recorded, 0:00.500 spent)\n",
            ),
            (
                Some(500),
                750,
                Decision::Skipped,
                0,
                250,
                "stoop: saved 0:00.000 for build (0:00.500 recorded, 0:00.750 spent)\n",
            ),
            (
                None,
                750,
                Decision::Skipped,
                0,
                750,
                "stoop: savings unknown for build (no recorded duration, 0:00.750 spent)\n",
            ),
        ] {
            outcome.measure = Measure::Skip {
                duration_ms: recorded,
                age_s: 4,
                inputs: 17,
            };
            outcome.report.decision = Some(decision);
            log.clear();
            let contribution = settle_at(&outcome, spent, Some(&mut log)).unwrap();
            let c = contribution.counters;
            assert_eq!(contribution.baseline_ms, recorded);
            assert_eq!(log, expected.as_bytes());
            assert_eq!((c.saved_ms, c.largest_saved_ms), (saved, saved));
            assert_eq!(c.overhead_ms, overhead);
            assert_eq!(c.skipped_unknown, u64::from(recorded.is_none()));
            assert_eq!(
                settle_at(&outcome, spent, None::<std::io::Sink>),
                Some(contribution)
            );
        }
    }
}

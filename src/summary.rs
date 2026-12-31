#[cfg(unix)]
use crate::ledger::{self, FlushRow, Row};
#[cfg(unix)]
use crate::run;
#[cfg(unix)]
use serde::Serialize;
#[cfg(unix)]
use std::collections::BTreeMap;
#[cfg(unix)]
use std::io::{BufRead, BufReader, Write};

#[cfg(unix)]
const SUMMARY_LIMIT: usize = 512 * 1024;

#[cfg(unix)]
fn is_zero(count: &u64) -> bool {
    *count == 0
}

#[cfg(unix)]
#[derive(Serialize)]
struct Totals {
    v: u8,
    job: String,
    scope: String,
    event: String,
    mode: &'static str,
    record: bool,
    full: bool,
    attempt: u64,
    store: String,
    commands: u64,
    skipped: u64,
    would_skip: u64,
    skipped_shared: u64,
    queued: u64,
    published: u64,
    publish_failed: u64,
    queue_failed: u64,
    unconfirmed: u64,
    failure_reason: Option<crate::pass::FailureReason>,
    #[serde(skip_serializing_if = "crate::pass::Stages::is_zero")]
    stages: crate::pass::Stages,
    exited_early: u64,
    would_exit_early: u64,
    contested: u64,
    would_skip_failed: u64,
    ran: u64,
    recorded: u64,
    unrecorded: u64,
    failed: u64,
    untraced: u64,
    plain: u64,
    off: u64,
    dropped: u64,
    lookup_ms: u64,
    command_ms: u64,
    saved_ms: u64,
    /// Commands whose pass the path guard kept out of the relay, and what it refused in them by
    /// `kind/category`. Counts only; absent when the guard refused nothing.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    guard_refused: BTreeMap<String, u64>,
    #[serde(skip_serializing_if = "is_zero")]
    guard_refused_commands: u64,
}

#[cfg(unix)]
impl Totals {
    fn new() -> Self {
        let store = run::env_str("STOOP_STORE_STATE").unwrap_or_default();
        Self {
            v: 1,
            job: crate::safe_workflow(&run::env_str("GITHUB_JOB").unwrap_or_default()),
            scope: crate::safe_workflow(&run::env_str("STOOP_SCOPE").unwrap_or_default()),
            event: crate::safe_workflow(&run::env_str("GITHUB_EVENT_NAME").unwrap_or_default()),
            mode: if run::env_switch("STOOP_OFF", true) {
                "off"
            } else {
                "on"
            },
            record: !run::env_switch("STOOP_NO_RECORD", true),
            full: run::env_switch("STOOP_FULL", true) || run::env_switch("STOOP_SHADOW", true),
            attempt: run::env_str("GITHUB_RUN_ATTEMPT")
                .and_then(|value| value.parse().ok())
                .filter(|attempt| *attempt > 0)
                .unwrap_or(1),
            store: if matches!(
                store.as_str(),
                "restored" | "verified" | "untrusted" | "cold" | "none"
            ) {
                store
            } else {
                "unknown".into()
            },
            commands: 0,
            skipped: 0,
            would_skip: 0,
            skipped_shared: 0,
            queued: 0,
            published: 0,
            publish_failed: 0,
            queue_failed: 0,
            unconfirmed: 0,
            failure_reason: None,
            stages: crate::pass::Stages::default(),
            exited_early: 0,
            would_exit_early: 0,
            contested: 0,
            would_skip_failed: 0,
            ran: 0,
            recorded: 0,
            unrecorded: 0,
            failed: 0,
            untraced: 0,
            plain: 0,
            off: 0,
            dropped: 0,
            lookup_ms: 0,
            command_ms: 0,
            saved_ms: 0,
            guard_refused: BTreeMap::new(),
            guard_refused_commands: 0,
        }
    }

    fn add(&mut self, row: &Row) {
        self.commands = self.commands.saturating_add(1);
        let count = match row.decision.as_str() {
            "skipped" => Some(&mut self.skipped),
            "would-skip" => Some(&mut self.would_skip),
            "exited-early" => Some(&mut self.exited_early),
            "would-skip-failed" => Some(&mut self.would_skip_failed),
            "ran" => Some(&mut self.ran),
            "recorded" => Some(&mut self.recorded),
            "unrecorded" => Some(&mut self.unrecorded),
            "failed" => None,
            "untraced" => Some(&mut self.untraced),
            "plain" => Some(&mut self.plain),
            "off" => Some(&mut self.off),
            _ => return,
        };
        if let Some(count) = count {
            *count = count.saturating_add(1);
        }
        self.skipped_shared = self
            .skipped_shared
            .saturating_add(u64::from(row.decision == "skipped" && row.origin.is_some()));
        self.queue_failed = self
            .queue_failed
            .saturating_add(u64::from(row.queue_failed));
        self.would_exit_early = self
            .would_exit_early
            .saturating_add(u64::from(row.would_exit_early));
        self.contested = self.contested.saturating_add(u64::from(row.contested));
        if row.status != 0 {
            self.failed = self.failed.saturating_add(1);
        }
        self.dropped = self.dropped.saturating_add(row.dropped as u64);
        self.lookup_ms = self.lookup_ms.saturating_add(row.lookup_ms);
        self.command_ms = self.command_ms.saturating_add(row.command_ms);
        self.saved_ms = self.saved_ms.saturating_add(row.saved_ms);
    }

    fn add_shared(&mut self, rows: &[Row], flushes: &BTreeMap<String, crate::pass::FlushSnapshot>) {
        let mut instances = BTreeMap::<&str, (u64, u64, u64)>::new();
        for row in rows {
            if let Some(id) = row
                .queued_instance
                .as_deref()
                .filter(|id| crate::pass::valid_instance(id))
            {
                let entry = instances.entry(id).or_default();
                entry.0 = entry.0.saturating_add(1);
            }
        }
        for (id, snapshot) in flushes {
            let entry = instances.entry(id).or_default();
            entry.0 = entry.0.max(snapshot.publish_queued);
            entry.1 = snapshot.published;
            entry.2 = snapshot.publish_failed;
            self.stages.merge(&snapshot.stages, u64::saturating_add);
            if self.failure_reason.is_none() {
                self.failure_reason = snapshot.failure_reason;
            }
        }
        for (queued, published, failed) in instances.into_values() {
            self.queued = self.queued.saturating_add(queued);
            self.published = self.published.saturating_add(published);
            self.publish_failed = self.publish_failed.saturating_add(failed);
            self.unconfirmed = self
                .unconfirmed
                .saturating_add(queued.saturating_sub(published.saturating_add(failed)));
        }
    }

    fn add_guard(&mut self, guards: &BTreeMap<String, GuardGroup>) {
        for group in guards.values() {
            self.guard_refused_commands =
                self.guard_refused_commands.saturating_add(group.commands);
            for (key, count) in group.counts.iter() {
                let slot = self.guard_refused.entry(key.to_owned()).or_default();
                *slot = slot.saturating_add(count);
            }
        }
    }
}

#[cfg(unix)]
fn markdown(text: &str) -> String {
    let mut result = String::new();
    for ch in text.chars() {
        match ch {
            '&' => result.push_str("&amp;"),
            '<' => result.push_str("&lt;"),
            '>' => result.push_str("&gt;"),
            '|' => result.push_str("&#124;"),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            c if c.is_control()
                || matches!(
                    c,
                    '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                ) =>
            {
                result.push_str(&format!("\\u{{{:x}}}", c as u32));
            }
            // Entities decode as text after Markdown parsing, so punctuation cannot form
            // links, images, autolinks, emphasis, code, headings, or table separators.
            c if c.is_ascii_punctuation() => result.push_str(&format!("&#{};", c as u32)),
            c => result.push(c),
        }
    }
    result
}

#[cfg(unix)]
fn report(rows: &[Row], totals: &Totals) -> String {
    let mut text = format!(
        "## stoop\n\nCommands: {}. Stooped: {}. Would stoop: {}. Would stoop but failed: {}. Ran: {}. Recorded: {}. Unrecorded: {}. Failed: {}. Untraced: {}. Plain: {}. Off: {}.\n\n",
        totals.commands, totals.skipped, totals.would_skip, totals.would_skip_failed, totals.ran,
        totals.recorded, totals.unrecorded, totals.failed, totals.untraced, totals.plain, totals.off
    );
    text.push_str(&format!(
        "Stooped with a shared pass: {}. Queued: {}. Published: {}. Publish failed: {}. Queue failed: {}. Unconfirmed: {}. Exited early: {}. Would exit early: {}. Contested: {}.\n\n",
        totals.skipped_shared, totals.queued, totals.published, totals.publish_failed,
        totals.queue_failed, totals.unconfirmed, totals.exited_early, totals.would_exit_early, totals.contested
    ));
    if let Some(reason) = totals.failure_reason {
        text.push_str(&format!(
            "Shared publication: {}.\n\n",
            markdown(reason.message())
        ));
    }
    if !totals.stages.is_zero() {
        use std::fmt::Write as _;
        text.push_str("Pass delivery (retries/failures): ");
        let mut separator = "";
        for (name, count) in totals.stages.counts() {
            if count.retried != 0 || count.failed != 0 {
                write!(text, "{separator}{name} {}/{}", count.retried, count.failed).unwrap();
                separator = ", ";
            }
        }
        text.push_str(".\n\n");
    }
    if !totals.guard_refused.is_empty() {
        let counts = totals
            .guard_refused
            .iter()
            .map(|(key, count)| format!("{key}={count}"))
            .collect::<Vec<_>>()
            .join(", ");
        text.push_str(&format!(
            "Path guard kept {} commands out of the relay. By observation and rule class: {}.\n\n",
            totals.guard_refused_commands,
            markdown(&counts)
        ));
    }
    text.push_str(&format!(
        "Lookup: {} ms. Command: {} ms. Estimated saved: {} ms.\n\n",
        totals.lookup_ms, totals.command_ms, totals.saved_ms
    ));
    let mut misses = BTreeMap::<&str, u64>::new();
    for row in rows {
        if matches!(
            row.decision.as_str(),
            "ran" | "unrecorded" | "plain" | "untraced"
        ) {
            *misses
                .entry(ledger::reason_code(&row.reason_code))
                .or_default() += 1;
        }
    }
    if !misses.is_empty() {
        text.push_str("Misses by reason:\n");
        for (reason, count) in misses {
            text.push_str(&format!("- {reason}: {count}\n"));
        }
        text.push('\n');
    }
    text.push_str(
        "| Decision | Status | Directory | Command | Lookup ms | Command ms | Estimated saved ms | Reason |\n| --- | ---: | --- | --- | ---: | ---: | ---: | --- |\n",
    );
    let mut included = 0;
    for row in rows {
        let line = format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} |\n",
            markdown(match row.decision.as_str() {
                "skipped" => "stooped",
                "would-skip" => "would stoop",
                "would-skip-failed" => "would stoop but failed",
                decision => decision,
            }),
            row.status,
            markdown(&row.dir),
            markdown(&row.command),
            row.lookup_ms,
            row.command_ms,
            row.saved_ms,
            markdown(&row.reason)
        );
        // Reserve enough room for a maximum-length count and the final newline.
        if text.len().saturating_add(line.len()).saturating_add(64) > SUMMARY_LIMIT {
            break;
        }
        text.push_str(&line);
        included += 1;
    }
    if included < rows.len() {
        text.push_str(&format!("\n{} more\n", rows.len() - included));
    }
    text
}

#[cfg(unix)]
fn merge_flush(
    flushes: &mut BTreeMap<String, crate::pass::FlushSnapshot>,
    snapshot: crate::pass::FlushSnapshot,
) {
    flushes
        .entry(snapshot.instance_id.clone())
        .and_modify(|old| {
            old.publish_queued = old.publish_queued.max(snapshot.publish_queued);
            old.published = old.published.max(snapshot.published);
            old.publish_failed = old.publish_failed.max(snapshot.publish_failed);
            old.failed = old.failed.max(snapshot.failed);
            old.stages.merge(&snapshot.stages, u64::max);
            if old.failure_reason.is_none() {
                old.failure_reason = snapshot.failure_reason;
            }
        })
        .or_insert(snapshot);
}

/// The commands in one scope whose pass the path guard refused, and what it refused in them.
#[cfg(unix)]
#[derive(Default)]
struct GuardGroup {
    commands: u64,
    counts: crate::guard_diag::Counts,
}

/// The `stoop: guard-refusals` payload: counts by scope, never a name. `None` when the guard
/// refused nothing.
#[cfg(unix)]
fn guard_line(job: &str, guards: &BTreeMap<String, GuardGroup>) -> Option<String> {
    #[derive(Serialize)]
    struct Group<'a> {
        scope: &'a str,
        commands: u64,
        counts: BTreeMap<&'a str, u64>,
    }
    #[derive(Serialize)]
    struct Line<'a> {
        v: u8,
        job: &'a str,
        scopes: Vec<Group<'a>>,
    }
    if guards.is_empty() {
        return None;
    }
    let line = Line {
        v: 1,
        job,
        scopes: guards
            .iter()
            .map(|(scope, group)| Group {
                scope,
                commands: group.commands,
                counts: group.counts.iter().collect(),
            })
            .collect(),
    };
    Some(serde_json::to_string(&line).expect("guard refusals serialize"))
}

#[cfg(unix)]
type Ledger = (
    Vec<Row>,
    BTreeMap<String, crate::pass::FlushSnapshot>,
    BTreeMap<String, GuardGroup>,
);

#[cfg(unix)]
fn read() -> Ledger {
    match ledger::with_reader(|file| {
        let mut rows = Vec::new();
        let mut flushes = BTreeMap::<String, crate::pass::FlushSnapshot>::new();
        let mut guards = BTreeMap::<String, GuardGroup>::new();
        for line in BufReader::new(file).lines() {
            let Ok(line) = line else {
                eprintln!("stoop: ledger: invalid row; continuing");
                continue;
            };
            if let Ok(row) = serde_json::from_str::<Row>(&line) {
                if row.v == 1
                    && matches!(
                        row.decision.as_str(),
                        "skipped"
                            | "would-skip"
                            | "exited-early"
                            | "would-skip-failed"
                            | "ran"
                            | "recorded"
                            | "unrecorded"
                            | "failed"
                            | "untraced"
                            | "plain"
                            | "off"
                    )
                {
                    rows.push(row);
                    continue;
                }
            }
            if let Ok(flush) = serde_json::from_str::<FlushRow>(&line) {
                if flush.v == 1 && flush.kind == "pass-flush" && flush.snapshot.valid() {
                    merge_flush(&mut flushes, flush.snapshot);
                    continue;
                }
            }
            if let Ok(guard) = serde_json::from_str::<ledger::GuardRow>(&line) {
                if guard.v == 1 && guard.kind == ledger::GUARD_ROW_KIND {
                    if let Some(counts) = crate::guard_diag::Counts::parse(&guard.counts) {
                        let group = guards.entry(guard.scope).or_default();
                        group.commands = group.commands.saturating_add(1);
                        group.counts.merge(&counts);
                        continue;
                    }
                }
            }
            eprintln!("stoop: ledger: invalid row; continuing");
        }
        (rows, flushes, guards)
    }) {
        Ok(Some(data)) => data,
        Ok(None) => (Vec::new(), BTreeMap::new(), BTreeMap::new()),
        Err(error) => {
            eprintln!(
                "stoop: ledger: {}; continuing",
                crate::safe_workflow(&error.to_string())
            );
            (Vec::new(), BTreeMap::new(), BTreeMap::new())
        }
    }
}

/// The totals a job report sends.
#[cfg(unix)]
#[derive(Serialize)]
#[cfg_attr(test, derive(Default))]
pub(crate) struct JobTotals {
    pub(crate) commands: u64,
    skipped: u64,
    skipped_shared: u64,
    would_skip: u64,
    would_skip_failed: u64,
    exited_early: u64,
    ran: u64,
    recorded: u64,
    unrecorded: u64,
    failed: u64,
    untraced: u64,
    plain: u64,
    off: u64,
    lookup_ms: u64,
    command_ms: u64,
    saved_ms: u64,
}

/// Fold the command evidence and the same counts as `stoop summary` from one ledger snapshot.
#[cfg(unix)]
pub(crate) fn job_totals(mut observe: impl FnMut(&Row)) -> JobTotals {
    let (rows, _, _) = read();
    let mut totals = Totals::new();
    for row in &rows {
        totals.add(row);
        observe(row);
    }
    JobTotals {
        commands: totals.commands,
        skipped: totals.skipped,
        skipped_shared: totals.skipped_shared,
        would_skip: totals.would_skip,
        would_skip_failed: totals.would_skip_failed,
        exited_early: totals.exited_early,
        ran: totals.ran,
        recorded: totals.recorded,
        unrecorded: totals.unrecorded,
        failed: totals.failed,
        untraced: totals.untraced,
        plain: totals.plain,
        off: totals.off,
        lookup_ms: totals.lookup_ms,
        command_ms: totals.command_ms,
        saved_ms: totals.saved_ms,
    }
}

#[cfg(unix)]
pub(crate) fn print() {
    let (rows, flushes, guards) = read();
    let mut totals = Totals::new();
    for row in &rows {
        totals.add(row);
    }
    totals.add_shared(&rows, &flushes);
    totals.add_guard(&guards);
    println!(
        "stoop: totals {}",
        serde_json::to_string(&totals).expect("totals serialize")
    );
    if let Some(line) = guard_line(&totals.job, &guards) {
        println!("stoop: guard-refusals {line}");
    }
    if let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY").filter(|path| !path.is_empty()) {
        let result = ledger::open_summary_file(std::path::Path::new(&path))
            .and_then(|mut file| file.write_all(report(&rows, &totals).as_bytes()));
        if let Err(error) = result {
            eprintln!(
                "stoop: summary: {}; continuing",
                crate::safe_workflow(&error.to_string())
            );
        }
    }
}

#[allow(dead_code)]
#[cfg(windows)]
pub(crate) fn print() {}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::pass::{FailureReason, FlushSnapshot, StageCount, Stages};

    fn row(instance: Option<&str>, failed: bool) -> Row {
        serde_json::from_value(serde_json::json!({
            "v": 1, "decision": "recorded", "status": 0, "key": "k",
            "record": true, "shadow": false, "full": false, "lookup_ms": 0,
            "command_ms": 0, "dropped": 0, "reason": "", "dir": ".", "command": "test",
            "queued_instance": instance, "queue_failed": failed
        }))
        .unwrap()
    }

    #[test]
    fn summary_omits_empty_delivery_counters() {
        let totals = Totals::new();
        assert!(serde_json::to_value(&totals)
            .unwrap()
            .get("stages")
            .is_none());
        assert!(!report(&[], &totals).contains("Pass delivery"));
    }

    #[test]
    fn flush_snapshots_count_confirmed_passes_once_and_leave_pending_visible() {
        let first = "1".repeat(32);
        let second = "2".repeat(32);
        let rows = vec![
            row(Some(&first), false),
            row(Some(&first), false),
            row(Some(&second), false),
            row(None, true),
        ];
        let mut flushes = BTreeMap::new();
        let later = FlushSnapshot {
            instance_id: first.clone(),
            publish_queued: 2,
            published: 1,
            publish_failed: 0,
            failed: 0,
            pending: 1,
            failure_reason: None,
            stages: Stages {
                publish: StageCount {
                    retried: 2,
                    failed: 0,
                },
                ..Stages::default()
            },
        };
        assert!(later.valid());
        merge_flush(&mut flushes, later.clone());
        let earlier = FlushSnapshot {
            publish_queued: 1,
            published: 0,
            pending: 1,
            stages: Stages {
                publish: StageCount {
                    retried: 1,
                    failed: 0,
                },
                ..Stages::default()
            },
            ..later
        };
        merge_flush(&mut flushes, earlier);
        let failed = FlushSnapshot {
            instance_id: second,
            publish_queued: 2,
            published: 1,
            publish_failed: 1,
            failed: 1,
            pending: 0,
            failure_reason: Some(FailureReason::Quota),
            stages: Stages {
                publish: StageCount {
                    retried: 3,
                    failed: 1,
                },
                ..Stages::default()
            },
        };
        assert!(failed.valid());
        merge_flush(&mut flushes, failed);
        let mut totals = Totals::new();
        for row in &rows {
            totals.add(row);
        }
        totals.add_shared(&rows, &flushes);
        assert_eq!(
            (
                totals.queued,
                totals.published,
                totals.publish_failed,
                totals.unconfirmed,
                totals.queue_failed
            ),
            (4, 2, 1, 1, 1)
        );
        let text = report(&rows, &totals);
        assert!(text.contains("Unconfirmed: 1"));
        assert!(text.contains(FailureReason::Quota.message()));
        assert!(text.contains("Pass delivery (retries/failures): publish 5/1."));
        assert_eq!(
            serde_json::to_value(&totals).unwrap()["stages"]["publish"],
            serde_json::json!({"retried":5, "failed":1})
        );
    }
}

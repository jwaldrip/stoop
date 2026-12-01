use crate::ledger::{self, Row};
use crate::run;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};

const SUMMARY_LIMIT: usize = 512 * 1024;

#[derive(Serialize)]
struct Totals {
    v: u8,
    job: String,
    mode: &'static str,
    record: bool,
    full: bool,
    attempt: u64,
    store: String,
    commands: u64,
    skipped: u64,
    would_skip: u64,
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
}

impl Totals {
    fn new() -> Self {
        let store = run::env_str("STOOP_STORE_STATE").unwrap_or_default();
        Self {
            v: 1,
            job: run::env_str("GITHUB_JOB").unwrap_or_default(),
            mode: if run::env_switch("STOOP_OFF", true) {
                "off"
            } else if run::env_switch("STOOP_SHADOW", true) {
                "shadow"
            } else {
                "on"
            },
            record: !run::env_switch("STOOP_NO_RECORD", true),
            full: run::env_switch("STOOP_FULL", true),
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
        }
    }

    fn add(&mut self, row: &Row) {
        self.commands = self.commands.saturating_add(1);
        let count = match row.decision.as_str() {
            "skipped" => &mut self.skipped,
            "would-skip" => &mut self.would_skip,
            "would-skip-failed" => &mut self.would_skip_failed,
            "ran" => &mut self.ran,
            "recorded" => &mut self.recorded,
            "unrecorded" => &mut self.unrecorded,
            "failed" => &mut self.failed,
            "untraced" => &mut self.untraced,
            "plain" => &mut self.plain,
            "off" => &mut self.off,
            _ => return,
        };
        *count = count.saturating_add(1);
        self.dropped = self.dropped.saturating_add(row.dropped as u64);
        self.lookup_ms = self.lookup_ms.saturating_add(row.lookup_ms);
        self.command_ms = self.command_ms.saturating_add(row.command_ms);
    }
}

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
            c if c.is_control() => result.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => result.push(c),
        }
    }
    result
}

fn category(reason: &str) -> &'static str {
    let reason = reason.to_ascii_lowercase();
    if reason.contains("no proof") {
        "no proof yet"
    } else if reason.contains("input") && reason.contains("changed") {
        "input changed"
    } else if reason.contains("env") && reason.contains("changed") {
        "env changed"
    } else if reason.contains("expir") || reason.contains("age") {
        "expired"
    } else if reason.contains("output") && reason.contains("missing") {
        "output missing"
    } else if reason.contains("probe") {
        "probe"
    } else if reason.contains("not traced") || reason.contains("no tracer") {
        "not traced"
    } else if reason.contains("plain")
        || reason.contains("not installed")
        || reason.contains("explain")
    {
        "running plainly"
    } else {
        "other"
    }
}

fn report(rows: &[Row], totals: &Totals) -> String {
    let mut text = format!(
        "## stoop\n\nCommands: {}. Skipped: {}. Would skip: {}. Would skip but failed: {}. Ran: {}. Recorded: {}. Unrecorded: {}. Failed: {}. Untraced: {}. Plain: {}. Off: {}.\n\n",
        totals.commands, totals.skipped, totals.would_skip, totals.would_skip_failed, totals.ran,
        totals.recorded, totals.unrecorded, totals.failed, totals.untraced, totals.plain, totals.off
    );
    let mut misses = BTreeMap::<&str, u64>::new();
    for row in rows {
        if matches!(
            row.decision.as_str(),
            "ran" | "unrecorded" | "plain" | "untraced"
        ) {
            *misses.entry(category(&row.reason)).or_default() += 1;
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
        "| Decision | Status | Directory | Command | Reason |\n| --- | ---: | --- | --- | --- |\n",
    );
    let mut included = 0;
    for row in rows {
        let line = format!(
            "| {} | {} | {} | {} | {} |\n",
            markdown(&row.decision),
            row.status,
            markdown(&row.dir),
            markdown(&row.command),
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

pub(crate) fn print() {
    let mut rows = Vec::new();
    if let Some(dir) = ledger::directory() {
        match std::fs::File::open(dir.join("ledger-v1.jsonl")) {
            Ok(file) => {
                for line in BufReader::new(file).lines() {
                    match line
                        .ok()
                        .and_then(|line| serde_json::from_str::<Row>(&line).ok())
                    {
                        Some(row)
                            if row.v == 1
                                && matches!(
                                    row.decision.as_str(),
                                    "skipped"
                                        | "would-skip"
                                        | "would-skip-failed"
                                        | "ran"
                                        | "recorded"
                                        | "unrecorded"
                                        | "failed"
                                        | "untraced"
                                        | "plain"
                                        | "off"
                                ) =>
                        {
                            rows.push(row)
                        }
                        _ => eprintln!("stoop: ledger: invalid row; continuing"),
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => eprintln!(
                "stoop: ledger: {}; continuing",
                crate::safe_workflow(&error.to_string())
            ),
        }
    }
    let mut totals = Totals::new();
    for row in &rows {
        totals.add(row);
    }
    println!(
        "stoop: totals {}",
        serde_json::to_string(&totals).expect("totals serialize")
    );
    if let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY").filter(|path| !path.is_empty()) {
        let result = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .and_then(|mut file| file.write_all(report(&rows, &totals).as_bytes()));
        if let Err(error) = result {
            eprintln!(
                "stoop: summary: {}; continuing",
                crate::safe_workflow(&error.to_string())
            );
        }
    }
}

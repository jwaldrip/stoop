use crate::run::{self, Decision, Outcome};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Row {
    pub v: u8,
    pub decision: String,
    pub status: i32,
    pub key: String,
    pub record: bool,
    pub shadow: bool,
    pub full: bool,
    pub lookup_ms: u64,
    pub command_ms: u64,
    pub dropped: usize,
    pub reason: String,
    pub dir: String,
    pub command: String,
}

pub(crate) fn directory() -> Option<PathBuf> {
    if !run::env_switch("GITHUB_ACTIONS", true) {
        return None;
    }
    std::env::var_os("RUNNER_TEMP")
        .filter(|value| !value.is_empty())
        .map(|temp| PathBuf::from(temp).join("stoop"))
}

fn decision_text(decision: Decision) -> &'static str {
    match decision {
        Decision::Skipped => "skipped",
        Decision::WouldSkip => "would-skip",
        Decision::WouldSkipFailed => "would-skip-failed",
        Decision::Ran => "ran",
        Decision::Recorded => "recorded",
        Decision::Unrecorded => "unrecorded",
        Decision::Failed => "failed",
        Decision::Untraced => "untraced",
        Decision::Plain => "plain",
        Decision::Off => "off",
    }
}

pub(crate) fn append(outcome: &Outcome, argv: &[OsString], root: &Path, cwd: &Path) {
    let Some(dir) = directory() else {
        return;
    };
    let Some(row) = row_for(outcome, argv, root, cwd) else {
        return;
    };
    if let Err(error) = append_row(&dir, &row) {
        eprintln!(
            "stoop: ledger: {}; continuing",
            crate::safe_workflow(&error.to_string())
        );
    }
}

fn row_for(outcome: &Outcome, argv: &[OsString], root: &Path, cwd: &Path) -> Option<Row> {
    let decision = outcome.report.decision?;
    let relative = crate::pathutil::cwd_key(root, cwd);
    Some(Row {
        v: 1,
        decision: decision_text(decision).to_owned(),
        status: outcome.status,
        key: outcome.key.clone(),
        record: outcome.report.record,
        shadow: outcome.report.shadow,
        full: outcome.report.full,
        lookup_ms: outcome.report.lookup_ms,
        command_ms: outcome.report.command_ms,
        dropped: outcome.report.dropped,
        reason: outcome.report.reason.chars().take(200).collect(),
        dir: if relative.is_empty() {
            ".".into()
        } else {
            relative
        },
        command: argv
            .iter()
            .map(|word| word.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(200)
            .collect(),
    })
}

fn append_row(dir: &Path, row: &Row) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("ledger-v1.lock"))?;
    lock.lock()?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("ledger-v1.jsonl"))?;
    let mut line = serde_json::to_vec(row).map_err(io::Error::other)?;
    line.push(b'\n');
    file.write_all(&line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::run::{How, Report};

    #[test]
    fn every_outcome_decision_becomes_one_bounded_row() {
        let variants = [
            (Decision::Skipped, "skipped"),
            (Decision::WouldSkip, "would-skip"),
            (Decision::WouldSkipFailed, "would-skip-failed"),
            (Decision::Ran, "ran"),
            (Decision::Recorded, "recorded"),
            (Decision::Unrecorded, "unrecorded"),
            (Decision::Failed, "failed"),
            (Decision::Untraced, "untraced"),
            (Decision::Plain, "plain"),
            (Decision::Off, "off"),
        ];
        for (decision, expected) in variants {
            let outcome = Outcome {
                status: 7,
                key: "key".into(),
                how: How::Untraced,
                report: Report {
                    decision: Some(decision),
                    record: true,
                    shadow: true,
                    full: false,
                    lookup_ms: 41,
                    command_ms: 5230,
                    dropped: 2,
                    reason: "x".repeat(201),
                },
            };
            let argv = vec![OsString::from(format!("hello\n{}", "á".repeat(201)))];
            let row = row_for(&outcome, &argv, Path::new("/work"), Path::new("/work/sub")).unwrap();
            assert_eq!(row.decision, expected);
            assert_eq!(row.command.chars().count(), 200);
            assert_eq!(row.reason.chars().count(), 200);
            assert_eq!(row.dir, "sub");
            assert!(!serde_json::to_string(&row).unwrap().contains('\n'));
        }
        let outcome = Outcome {
            status: 2,
            key: String::new(),
            how: How::Untraced,
            report: Report::default(),
        };
        assert!(row_for(&outcome, &[], Path::new("."), Path::new(".")).is_none());
    }
}

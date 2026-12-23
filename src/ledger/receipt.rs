use crate::pass::{JobReceipt, ReceiptOutcome};
use crate::run::{self, How, Outcome};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::CString;
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_JOURNAL: u64 = 2 * 1024 * 1024;
static NEXT: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct Scope {
    repository: String,
    run: String,
    attempt: u64,
    job: String,
    sha: String,
    leg: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Event {
    Begin {
        scope: Option<Scope>,
        id: String,
    },
    End {
        scope: Option<Scope>,
        id: String,
        outcome: Option<ReceiptOutcome>,
    },
    Sources {
        scope: Option<Scope>,
        sources: Vec<(u64, Vec<u64>)>,
    },
}

fn enabled() -> bool {
    run::env_switch("GITHUB_ACTIONS", true)
        && std::env::var("STOOP_PASS_SEALED").as_deref() == Ok("1")
        && std::env::var("STOOP_PASS_MODE").as_deref() == Ok("on")
}

fn decimal(value: &str) -> Option<u64> {
    if value.starts_with('0') || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<u64>().ok().filter(|value| *value > 0)
}

fn scope() -> Option<Scope> {
    let (job, sha, leg) = crate::ci::job_identity()?;
    let repository = run::env_str("GITHUB_REPOSITORY")?.to_ascii_lowercase();
    if repository.is_empty() || !repository.contains('/') {
        return None;
    }
    let run = run::env_str("GITHUB_RUN_ID")?;
    decimal(&run)?;
    let attempt = decimal(&run::env_str("GITHUB_RUN_ATTEMPT")?)?;
    Some(Scope {
        repository,
        run,
        attempt,
        job,
        sha,
        leg,
    })
}

fn journal_name() -> Option<CString> {
    let repository = run::env_str("GITHUB_REPOSITORY")?.to_ascii_lowercase();
    let run = run::env_str("GITHUB_RUN_ID")?;
    let attempt = run::env_str("GITHUB_RUN_ATTEMPT")?;
    let job = run::env_str("GITHUB_JOB")?;
    let mut hash = blake3::Hasher::new();
    for value in [&repository, &run, &attempt, &job] {
        hash.update(&(value.len() as u64).to_le_bytes());
        hash.update(value.as_bytes());
    }
    CString::new(format!("receipt-v1-{}.jsonl", hash.finalize().to_hex())).ok()
}

fn append(name: &std::ffi::CStr, event: &Event) -> bool {
    super::directory().is_some_and(|dir| super::unix::append_receipt(&dir, name, event).is_ok())
}

thread_local! {
    // Outer Some means this thread opened a managed shell invocation.
    static CAPTURE: RefCell<Option<Option<ReceiptOutcome>>> = const { RefCell::new(None) };
}

pub(crate) struct CommandGuard {
    scope: Option<Scope>,
    name: CString,
    id: String,
    started: bool,
}

pub(crate) fn begin_command() -> Option<CommandGuard> {
    if !enabled() {
        return None;
    }
    let name = journal_name()?;
    CAPTURE.with(|capture| *capture.borrow_mut() = Some(None));
    let scope = scope();
    let id = format!(
        "{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let started = append(
        &name,
        &Event::Begin {
            scope: scope.clone(),
            id: id.clone(),
        },
    );
    // If the start could not be persisted, try to leave an explicit poison record.
    if !started {
        let _ = append(
            &name,
            &Event::Begin {
                scope: None,
                id: id.clone(),
            },
        );
    }
    Some(CommandGuard {
        scope,
        name,
        id,
        started,
    })
}

impl Drop for CommandGuard {
    fn drop(&mut self) {
        let outcome = CAPTURE.with(|capture| capture.borrow_mut().take().flatten());
        if !self.started {
            return;
        }
        let current = scope();
        let scope = if self.scope == current {
            self.scope.clone()
        } else {
            None
        };
        let _ = append(
            &self.name,
            &Event::End {
                scope,
                id: self.id.clone(),
                outcome,
            },
        );
    }
}

fn valid_key(key: &str) -> bool {
    key.strip_prefix("sh-").is_some_and(|s| {
        s.len() == 20
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn outcome_for(outcome: &Outcome) -> Option<ReceiptOutcome> {
    let key = outcome.key.clone();
    if !valid_key(&key) {
        return None;
    }
    if let Some(signature) = &outcome.report.receipt_failure {
        return Some(ReceiptOutcome::Failed {
            key,
            signature: signature.clone(),
        });
    }
    if outcome.status == 0 {
        if let Some(proof) = &outcome.report.replayed {
            return Some(ReceiptOutcome::Replayed {
                key,
                proof: proof.clone(),
            });
        }
        if !outcome.report.queue_failed
            && !outcome.report.contested
            && outcome.report.queued_instance.is_some()
        {
            if let How::Recorded { proof } = &outcome.how {
                return Some(ReceiptOutcome::Recorded {
                    key,
                    proof: proof.clone(),
                });
            }
        }
    }
    Some(ReceiptOutcome::Unknown { key })
}

pub(crate) fn capture_outcome(outcome: &Outcome) {
    CAPTURE.with(|capture| {
        if let Some(slot) = capture.borrow_mut().as_mut() {
            *slot = outcome_for(outcome);
        }
    });
}

pub(crate) fn append_sources(sources: Vec<(u64, Vec<u64>)>) {
    if enabled() && !sources.is_empty() {
        if let Some(name) = journal_name() {
            let _ = append(
                &name,
                &Event::Sources {
                    scope: scope(),
                    sources,
                },
            );
        }
    }
}

pub(crate) fn job_receipt() -> Result<Option<JobReceipt>, &'static str> {
    if !enabled() {
        return Ok(None);
    }
    let expected = scope().ok_or("missing job receipt identity")?;
    let Some(dir) = super::directory() else {
        return Err("missing job receipt directory");
    };
    let name = journal_name().ok_or("missing job receipt identity")?;
    super::unix::read_receipts(&dir, &name, |file| read_receipt(file, &expected))
        .map_err(|_| "cannot read job receipt")?
        .unwrap_or(Ok(None))
}

fn read_receipt(file: impl Read, expected: &Scope) -> Result<Option<JobReceipt>, &'static str> {
    let mut bytes = Vec::new();
    file.take(MAX_JOURNAL + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read job receipt")?;
    if bytes.len() as u64 > MAX_JOURNAL || (!bytes.is_empty() && bytes.last() != Some(&b'\n')) {
        return Err("incomplete job receipt journal");
    }
    if bytes.is_empty() {
        return Ok(None);
    }
    let mut begins = HashMap::<String, usize>::new();
    let mut outcomes = BTreeMap::<usize, ReceiptOutcome>::new();
    let mut sources = BTreeMap::<u64, Vec<u64>>::new();
    let mut jobs = HashSet::new();
    for (index, line) in bytes[..bytes.len() - 1].split(|b| *b == b'\n').enumerate() {
        let event: Event = serde_json::from_slice(line).map_err(|_| "invalid job receipt row")?;
        match event {
            Event::Begin { scope, id } => {
                if scope.as_ref() != Some(expected)
                    || id.is_empty()
                    || begins.insert(id, index).is_some()
                {
                    return Err("ambiguous job receipt start");
                }
            }
            Event::End { scope, id, outcome } => {
                if scope.as_ref() != Some(expected) {
                    return Err("mixed job receipt identity");
                }
                let index = begins.remove(&id).ok_or("unmatched job receipt outcome")?;
                let outcome = outcome.ok_or("missing job receipt outcome")?;
                if outcomes.insert(index, outcome).is_some() {
                    return Err("duplicate job receipt outcome");
                }
            }
            Event::Sources {
                scope,
                sources: rows,
            } => {
                if scope.as_ref() != Some(expected) {
                    return Err("mixed job receipt identity");
                }
                for (run, ids) in rows {
                    if run == 0 || ids.is_empty() {
                        return Err("invalid job receipt sources");
                    }
                    for id in ids {
                        if id == 0 || !jobs.insert(id) {
                            return Err("ambiguous job receipt source");
                        }
                        sources.entry(run).or_default().push(id);
                    }
                }
            }
        }
    }
    if !begins.is_empty() {
        return Err("unfinished job receipt outcome");
    }
    if outcomes.is_empty() && sources.is_empty() {
        return Ok(None);
    }
    let receipt = JobReceipt {
        v: 1,
        job: expected.job.clone(),
        sha: expected.sha.clone(),
        leg: expected.leg.clone(),
        outcomes: outcomes.into_values().collect(),
        sources: sources.into_iter().collect(),
    };
    if !receipt.valid() {
        return Err("invalid job receipt");
    }
    Ok(Some(receipt))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn test_scope() -> Scope {
        Scope {
            repository: "owner/repo".into(),
            run: "1".into(),
            attempt: 1,
            job: "test".into(),
            sha: "a".repeat(40),
            leg: None,
        }
    }

    fn read_events(events: &[Event], tail: &[u8]) -> Result<Option<JobReceipt>, &'static str> {
        let mut bytes = Vec::new();
        for event in events {
            serde_json::to_writer(&mut bytes, event).unwrap();
            bytes.push(b'\n');
        }
        bytes.extend_from_slice(tail);
        read_receipt(std::io::Cursor::new(bytes), &test_scope())
    }

    #[test]
    fn unfinished_or_partial_rows_never_publish() {
        let begin = Event::Begin {
            scope: Some(test_scope()),
            id: "a".into(),
        };
        assert!(read_events(&[begin], b"").is_err());
        assert!(read_events(&[], b"{").is_err());
        assert!(read_events(&[], b"\n").is_err());
    }

    #[test]
    fn identities_and_unmatched_outcomes_fail_closed() {
        let mut other = test_scope();
        other.run = "2".into();
        let wrong_job = Event::Begin {
            scope: Some(other),
            id: "a".into(),
        };
        assert!(read_events(&[wrong_job], b"").is_err());
        let unmatched = Event::End {
            scope: Some(test_scope()),
            id: "a".into(),
            outcome: Some(ReceiptOutcome::Unknown {
                key: format!("sh-{}", "a".repeat(20)),
            }),
        };
        assert!(read_events(&[unmatched], b"").is_err());
    }

    #[test]
    fn only_queued_records_and_accepted_replays_are_positive() {
        let key = format!("sh-{}", "a".repeat(20));
        let proof = format!("p-{}", "b".repeat(32));
        let mut outcome = Outcome {
            status: 0,
            key: key.clone(),
            how: How::Recorded {
                proof: proof.clone(),
            },
            measure: Default::default(),
            report: Default::default(),
        };
        assert_eq!(
            outcome_for(&outcome),
            Some(ReceiptOutcome::Unknown { key: key.clone() })
        );
        outcome.report.queued_instance = Some("queued".into());
        assert_eq!(
            outcome_for(&outcome),
            Some(ReceiptOutcome::Recorded {
                key: key.clone(),
                proof: proof.clone()
            })
        );
        outcome.report.queue_failed = true;
        assert_eq!(
            outcome_for(&outcome),
            Some(ReceiptOutcome::Unknown { key: key.clone() })
        );
        outcome.report.replayed = Some(proof.clone());
        assert_eq!(
            outcome_for(&outcome),
            Some(ReceiptOutcome::Replayed {
                key: key.clone(),
                proof
            })
        );
        outcome.status = 1;
        outcome.report.receipt_failure = Some(format!("s-{}", "c".repeat(64)));
        assert!(matches!(
            outcome_for(&outcome),
            Some(ReceiptOutcome::Failed { .. })
        ));
    }

    #[test]
    fn collects_ordered_outcomes_and_merged_sources() {
        let scope = Some(test_scope());
        let rows = [
            Event::Begin {
                scope: scope.clone(),
                id: "a".into(),
            },
            Event::Begin {
                scope: scope.clone(),
                id: "b".into(),
            },
            Event::End {
                scope: scope.clone(),
                id: "b".into(),
                outcome: Some(ReceiptOutcome::Unknown {
                    key: format!("sh-{}", "b".repeat(20)),
                }),
            },
            Event::End {
                scope: scope.clone(),
                id: "a".into(),
                outcome: Some(ReceiptOutcome::Unknown {
                    key: format!("sh-{}", "a".repeat(20)),
                }),
            },
            Event::Sources {
                scope: scope.clone(),
                sources: vec![(7, vec![8])],
            },
            Event::Sources {
                scope,
                sources: vec![(7, vec![9])],
            },
        ];
        let receipt = read_events(&rows, b"").unwrap().unwrap();
        assert_eq!(receipt.outcomes[0].key(), format!("sh-{}", "a".repeat(20)));
        assert_eq!(receipt.sources, vec![(7, vec![8, 9])]);
    }
}

//! Managed job evidence. The service authenticates the job ID; the encrypted
//! record identifies the commands. Neither is sufficient without the other.
use super::{invalid_response, CallError, Client, Request, Response};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::time::Instant;

pub(crate) const MAX_RECEIPT_JOBS: usize = 256;

#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReceiptId {
    pub run_id: String,
    pub run_attempt: u64,
    pub job_id: String,
}

impl ReceiptId {
    pub(crate) fn valid(&self) -> bool {
        let decimal = |s: &str| {
            !s.starts_with('0')
                && s.bytes().all(|b| b.is_ascii_digit())
                && s.parse::<u64>().is_ok_and(|id| id > 0)
        };
        self.run_attempt > 0 && decimal(&self.run_id) && decimal(&self.job_id)
    }
}

pub(crate) fn valid_receipt_ids(ids: &[ReceiptId]) -> bool {
    if !(1..=MAX_RECEIPT_JOBS).contains(&ids.len()) {
        return false;
    }
    let mut seen = HashSet::with_capacity(ids.len());
    ids.iter().all(|id| id.valid() && seen.insert(id))
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "how", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ReceiptOutcome {
    Recorded { key: String, proof: String },
    Replayed { key: String, proof: String },
    Failed { key: String, signature: String },
    Unknown { key: String },
}

fn hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

impl ReceiptOutcome {
    pub(crate) fn key(&self) -> &str {
        match self {
            Self::Recorded { key, .. }
            | Self::Replayed { key, .. }
            | Self::Failed { key, .. }
            | Self::Unknown { key } => key,
        }
    }

    fn valid(&self) -> bool {
        self.key().strip_prefix("sh-").is_some_and(|id| hex(id, 20))
            && match self {
                Self::Recorded { proof, .. } | Self::Replayed { proof, .. } => {
                    proof.strip_prefix("p-").is_some_and(|id| hex(id, 32))
                }
                Self::Failed { signature, .. } => {
                    signature.strip_prefix("s-").is_some_and(super::valid_hash)
                }
                Self::Unknown { .. } => true,
            }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct JobReceipt {
    pub v: u8,
    pub job: String,
    pub sha: String,
    #[serde(deserialize_with = "super::deserialize_required_option")]
    pub leg: Option<String>,
    pub outcomes: Vec<ReceiptOutcome>,
    /// Queue plans cite earlier runs and jobs. Citations are hints, never passes.
    pub sources: Vec<(u64, Vec<u64>)>,
}

impl JobReceipt {
    pub(crate) fn valid(&self) -> bool {
        if self.v != 1
            || self.job.len() > 256
            // The planner and writer bind the logical ID to the workflow.
            // The wire layer only admits a nonempty identifier.
            || self.job.is_empty()
            || !self.job.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
            || self.job.as_bytes()[0].is_ascii_digit()
            || self.job.starts_with('-')
            || !hex(&self.sha, 40)
            || self
                .leg
                .as_deref()
                .is_some_and(|leg| !leg.strip_prefix("l-").is_some_and(|id| hex(id, 32)))
            || self.outcomes.len() > 64
            || !self.outcomes.iter().all(ReceiptOutcome::valid)
            || self.sources.len() > 64
        {
            return false;
        }
        if self.sources.is_empty() {
            return !self.outcomes.is_empty();
        }
        let mut runs = HashSet::with_capacity(self.sources.len());
        let mut jobs = HashSet::new();
        self.sources.iter().all(|(run, ids)| {
            *run != 0
                && runs.insert(*run)
                && !ids.is_empty()
                && jobs.len() + ids.len() <= 500
                && ids.iter().all(|id| *id != 0 && jobs.insert(*id))
        })
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReceiptRecord {
    pub id: ReceiptId,
    pub state: ReceiptState,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ReceiptState {
    Found { receipt: JobReceipt },
    Absent,
    Unreadable,
}

fn remaining(deadline: Instant) -> Result<u64, CallError> {
    let ms = deadline
        .saturating_duration_since(Instant::now())
        .as_millis() as u64;
    if ms == 0 {
        Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into())
    } else {
        Ok(ms)
    }
}

impl Client {
    pub(crate) fn send_receipt(
        &self,
        receipt: JobReceipt,
        deadline: Instant,
    ) -> Result<(), CallError> {
        if !receipt.valid() {
            return Err(invalid_response());
        }
        let deadline = deadline.min(Instant::now() + super::CALL_TIMEOUT);
        let request = Request::Receipt {
            receipt,
            deadline_ms: remaining(deadline)?,
        };
        match self.call_until(&request, deadline)? {
            Response::Ok => Ok(()),
            _ => Err(invalid_response()),
        }
    }

    #[cfg(test)]
    pub(crate) fn receipts(
        &self,
        jobs: &[ReceiptId],
        deadline: Instant,
    ) -> Result<Vec<ReceiptRecord>, CallError> {
        #[derive(Serialize)]
        struct Batch<'a> {
            op: &'static str,
            jobs: &'a [ReceiptId],
            deadline_ms: u64,
        }
        if !valid_receipt_ids(jobs) {
            return Err(invalid_response());
        }
        let deadline = deadline.min(Instant::now() + super::CALL_TIMEOUT);
        let request = Batch {
            op: "receipts",
            jobs,
            deadline_ms: remaining(deadline)?,
        };
        let Response::Receipts { results } = self.call_until(&request, deadline)? else {
            return Err(invalid_response());
        };
        if results.len() != jobs.len()
            || results.iter().zip(jobs).any(|(result, id)| {
                result.id != *id
                    || matches!(&result.state, ReceiptState::Found { receipt } if !receipt.valid())
            })
        {
            return Err(invalid_response());
        }
        Ok(results)
    }
}

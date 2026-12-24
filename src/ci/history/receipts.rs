//! Bounded per-plan managed receipt reads, shared by history and verification.
use super::PastJob;
use crate::pass::{Client, JobReceipt, ReceiptId, ReceiptState, MAX_RECEIPT_JOBS};
use serde_json::{json, Value};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

const MAX_JOBS: usize = 4096;

pub(crate) struct ReceiptCache {
    client: Client,
    deadline: Instant,
    planner: String,
    rows: RefCell<BTreeMap<ReceiptId, ReceiptState>>,
    requests: Cell<u64>,
    jobs: Cell<u64>,
    found: Cell<u64>,
    absent: Cell<u64>,
    unreadable: Cell<u64>,
    elapsed: Cell<Duration>,
    throttled: Cell<bool>,
}

impl ReceiptCache {
    pub(crate) fn new(client: Client, deadline: Instant, planner: String) -> Self {
        Self {
            client,
            deadline,
            planner,
            rows: RefCell::new(BTreeMap::new()),
            requests: Cell::new(0),
            jobs: Cell::new(0),
            found: Cell::new(0),
            absent: Cell::new(0),
            unreadable: Cell::new(0),
            elapsed: Cell::new(Duration::ZERO),
            throttled: Cell::new(false),
        }
    }

    fn id(job: &PastJob) -> ReceiptId {
        ReceiptId {
            run_id: job.run_id.to_string(),
            run_attempt: job.attempt,
            job_id: job.job_id.to_string(),
        }
    }

    pub(crate) fn prefetch<'a>(&self, jobs: impl IntoIterator<Item = &'a PastJob>) {
        let mut seen = BTreeSet::new();
        let remaining = MAX_JOBS.saturating_sub(self.rows.borrow().len());
        let ids: Vec<_> = jobs
            .into_iter()
            .map(Self::id)
            .filter(|id| !self.rows.borrow().contains_key(id) && seen.insert(id.clone()))
            .take(remaining)
            .collect();
        for chunk in ids.chunks(MAX_RECEIPT_JOBS) {
            if self.throttled.get() || Instant::now() >= self.deadline {
                break;
            }
            self.requests.set(self.requests.get() + 1);
            self.jobs.set(self.jobs.get() + chunk.len() as u64);
            let start = Instant::now();
            let result = self.client.receipts(chunk, self.deadline);
            if result
                .as_ref()
                .err()
                .is_some_and(|err| err.code == "rate_limited")
            {
                self.throttled.set(true);
            }
            self.elapsed.set(self.elapsed.get() + start.elapsed());
            let mut rows = self.rows.borrow_mut();
            match result {
                Ok(records)
                    if records.len() == chunk.len()
                        && records.iter().zip(chunk).all(|(r, id)| &r.id == id) =>
                {
                    for record in records {
                        match &record.state {
                            ReceiptState::Found { .. } => self.found.set(self.found.get() + 1),
                            ReceiptState::Absent => self.absent.set(self.absent.get() + 1),
                            ReceiptState::Unreadable => {
                                self.unreadable.set(self.unreadable.get() + 1)
                            }
                        }
                        rows.insert(record.id, record.state);
                    }
                }
                _ => {
                    for id in chunk {
                        self.unreadable.set(self.unreadable.get() + 1);
                        rows.insert(id.clone(), ReceiptState::Unreadable);
                    }
                }
            }
        }
    }

    pub(crate) fn get(
        &self,
        job: &PastJob,
        logical: &str,
        digest: Option<&str>,
    ) -> Result<JobReceipt, &'static str> {
        const UNAVAILABLE: &str = "managed receipt unavailable";
        let mut rows = self.rows.borrow_mut();
        let state = rows.get_mut(&Self::id(job)).ok_or(UNAVAILABLE)?;
        let ReceiptState::Found { receipt } = state else {
            return Err(UNAVAILABLE);
        };
        // A verified recording for a different matrix value is readable,
        // but cannot certify this leg or clear its intervening outcomes.
        if receipt.job == logical && receipt.sha == job.sha {
            if receipt.leg.as_deref() == digest {
                return Ok(receipt.clone());
            }
            if receipt.leg.is_some() && digest.is_some() {
                return Err("leg value changed");
            }
        }
        *state = ReceiptState::Unreadable;
        self.found.set(self.found.get().saturating_sub(1));
        self.unreadable.set(self.unreadable.get() + 1);
        Err(UNAVAILABLE)
    }

    /// The service answered that the job left no receipt. Unreadable,
    /// mismatched and unqueried receipts are not absent.
    pub(crate) fn absent(&self, job: &PastJob) -> bool {
        matches!(
            self.rows.borrow().get(&Self::id(job)),
            Some(ReceiptState::Absent)
        )
    }

    pub(crate) fn planner(&self, job: &PastJob) -> Option<JobReceipt> {
        self.prefetch([job]);
        self.get(job, &self.planner, None).ok()
    }

    pub(crate) fn telemetry(&self) -> Value {
        json!({"requests":self.requests.get(),"jobs":self.jobs.get(),"found":self.found.get(),"absent":self.absent.get(),"unreadable":self.unreadable.get()})
    }

    pub(crate) fn millis(&self) -> u64 {
        self.elapsed.get().as_millis().min(u64::MAX as u128) as u64
    }
}

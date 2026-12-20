//! Only the inventory and the negotiation with the relay live for the whole
//! plan. Every fetch starts at page one, including the final veto check.
use crate::pass::{
    BatchError, BatchResult, CallError, Candidate, CandidateQuery, Client, Unsupported,
    MAX_BATCH_KEYS, MAX_CANDIDATE_PAGES,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    time::Instant,
};

pub(super) trait BatchClient {
    // A successful reply has already passed the client's exact echo, order,
    // cardinality and candidate page checks.
    fn batch_candidates(
        &self,
        queries: &[CandidateQuery],
        deadline: Option<Instant>,
    ) -> Result<Vec<BatchResult>, BatchError>;
}

impl BatchClient for Client {
    fn batch_candidates(
        &self,
        queries: &[CandidateQuery],
        deadline: Option<Instant>,
    ) -> Result<Vec<BatchResult>, BatchError> {
        Client::batch_candidates(self, queries, deadline)
    }
}

#[derive(Clone, Copy)]
pub(super) enum Phase {
    Discovery,
    Revalidation,
}

#[derive(Default)]
pub(super) struct LookupStats {
    fallback: Option<&'static str>,
    discovery_requests: usize,
    discovery_keys: usize,
    discovery_pages: usize,
    revalidation_requests: usize,
    revalidation_keys: usize,
    pub per_key_lookups: usize,
}

#[derive(Default)]
pub(super) struct Lookup<'a> {
    inventory: Vec<&'a str>,
    position: BTreeMap<&'a str, usize>,
    pub stats: LookupStats,
}

#[derive(Default)]
struct Scan {
    pages: usize,
    rows: Vec<Candidate>,
}

type Resolution = (String, Result<Vec<Candidate>, CallError>);

#[derive(Default)]
pub(super) struct Fetched {
    pub resolved: Vec<Resolution>,
    pub throttled: Option<CallError>,
}

fn refusal(code: &str) -> CallError {
    CallError {
        code: code.to_owned(),
        message: String::new(),
    }
}

impl<'a> Lookup<'a> {
    pub fn new(keys: impl IntoIterator<Item = &'a str>) -> Self {
        let mut lookup = Self::default();
        for key in keys {
            lookup.position.entry(key).or_insert_with(|| {
                let index = lookup.inventory.len();
                lookup.inventory.push(key);
                index
            });
        }
        lookup
    }

    pub fn batching(&self) -> bool {
        self.stats.fallback.is_none()
    }

    // Only fill a batch once a leg actually needs a lookup. Wrap to earlier
    // unsettled keys, but always send the batch in inventory order.
    pub fn fill(&self, needed: &str, settled: impl Fn(&str) -> bool) -> Vec<&'a str> {
        let start = self.position[needed];
        let mut keys: Vec<_> = self.inventory[start..]
            .iter()
            .chain(&self.inventory[..start])
            .copied()
            .filter(|key| !settled(key))
            .take(MAX_BATCH_KEYS)
            .collect();
        keys.sort_unstable_by_key(|key| self.position[*key]);
        keys
    }

    pub fn selected(&self, keys: &BTreeSet<&str>) -> Vec<&'a str> {
        self.inventory
            .iter()
            .copied()
            .filter(|key| keys.contains(*key))
            .collect()
    }

    pub fn fetch(
        &mut self,
        client: &impl BatchClient,
        keys: &[&str],
        deadline: Instant,
        phase: Phase,
    ) -> Fetched {
        let mut fetched = Fetched::default();
        if !self.batching() || Instant::now() >= deadline {
            return fetched;
        }
        let mut queue: VecDeque<_> = keys
            .iter()
            .map(|key| {
                let query = CandidateQuery {
                    key: (*key).to_owned(),
                    cursor: None,
                };
                (query, Scan::default())
            })
            .collect();
        while !queue.is_empty() && Instant::now() < deadline {
            let width = queue.len().min(MAX_BATCH_KEYS);
            let (queries, scans): (Vec<_>, Vec<_>) = queue.drain(..width).unzip();
            // Count logical batch calls, not the client's internal throttle
            // retry. A continuation is another request, not another key.
            let starts = queries.iter().filter(|q| q.cursor.is_none()).count();
            match phase {
                Phase::Discovery => {
                    self.stats.discovery_requests += 1;
                    self.stats.discovery_keys += starts;
                }
                Phase::Revalidation => {
                    self.stats.revalidation_requests += 1;
                    self.stats.revalidation_keys += starts;
                }
            }
            let results = match client.batch_candidates(&queries, Some(deadline)) {
                Ok(results) => results,
                Err(BatchError::Unsupported(by)) => {
                    self.stats.fallback = Some(match by {
                        Unsupported::Relay => "relay",
                        Unsupported::Service => "service",
                    });
                    break;
                }
                Err(BatchError::Call(error)) => {
                    // Only the keys in this request were refused. Never
                    // expose a partial scan, even on a failed continuation.
                    for query in queries {
                        fetched
                            .resolved
                            .push((query.key, Err(refusal(&error.code))));
                    }
                    if error.code == "rate_limited" {
                        fetched.throttled = Some(error);
                        break;
                    }
                    continue;
                }
            };
            for (result, mut scan) in results.into_iter().zip(scans) {
                let Some(page) = result.page else {
                    fetched
                        .resolved
                        .push((result.key, Err(refusal("unavailable"))));
                    continue;
                };
                if matches!(phase, Phase::Discovery) {
                    self.stats.discovery_pages += 1;
                }
                scan.pages += 1;
                if scan.pages == MAX_CANDIDATE_PAGES && page.next_cursor.is_some() {
                    fetched
                        .resolved
                        .push((result.key, Err(refusal("too_large"))));
                    continue;
                }
                if scan.rows.is_empty() {
                    scan.rows = page.candidates;
                } else {
                    scan.rows.extend(page.candidates);
                }
                if page.next_cursor.is_some() {
                    let query = CandidateQuery {
                        key: result.key,
                        cursor: page.next_cursor,
                    };
                    queue.push_back((query, scan));
                } else {
                    fetched.resolved.push((result.key, Ok(scan.rows)));
                }
            }
        }
        fetched
    }

    pub fn report(&self, refused_keys: usize, throttled: bool) -> Value {
        json!({
            "mode": if self.batching() { "batch" } else { "per_key" },
            "fallback": self.stats.fallback,
            "discovery_requests": self.stats.discovery_requests,
            "discovery_keys": self.stats.discovery_keys,
            "discovery_pages": self.stats.discovery_pages,
            "revalidation_requests": self.stats.revalidation_requests,
            "revalidation_keys": self.stats.revalidation_keys,
            "per_key_lookups": self.stats.per_key_lookups,
            "refused_keys": refused_keys,
            "throttled": throttled,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pass::{BatchPage, KeyRefusal};
    use std::{cell::RefCell, time::Duration};

    struct Fake<F> {
        answer: F,
        calls: RefCell<Vec<Vec<CandidateQuery>>>,
        deadline: Instant,
    }

    fn fake<F>(answer: F) -> Fake<F>
    where
        F: Fn(&[CandidateQuery], usize) -> Result<Vec<BatchResult>, BatchError>,
    {
        Fake {
            answer,
            calls: RefCell::default(),
            deadline: Instant::now() + Duration::from_secs(60),
        }
    }

    impl<F> BatchClient for Fake<F>
    where
        F: Fn(&[CandidateQuery], usize) -> Result<Vec<BatchResult>, BatchError>,
    {
        fn batch_candidates(
            &self,
            queries: &[CandidateQuery],
            deadline: Option<Instant>,
        ) -> Result<Vec<BatchResult>, BatchError> {
            assert_eq!(deadline, Some(self.deadline));
            let mut calls = self.calls.borrow_mut();
            calls.push(queries.to_vec());
            (self.answer)(queries, calls.len())
        }
    }

    fn page(query: &CandidateQuery, number: usize, more: bool) -> BatchResult {
        let signature = format!("s-{number:064x}");
        let candidate = serde_json::from_value(json!({
            "signature": signature, "proof_hash": "1".repeat(64),
            "origin": {"run_id": "10", "run_attempt": 1}, "contested_by": null,
            "pathset": {"id": format!("ps-{}", "2".repeat(64)), "blob_hash": "2".repeat(64)},
            "content": format!("c-{}", "3".repeat(64)),
        }))
        .unwrap();
        BatchResult {
            key: query.key.clone(),
            cursor: query.cursor.clone(),
            page: Some(BatchPage {
                candidates: vec![candidate],
                next_cursor: more.then_some(signature),
            }),
            refusal: None,
        }
    }

    #[test]
    fn forty_keys_take_three_lazy_batches_then_three_fresh_batches() {
        let inventory: Vec<_> = (0..40).map(|i| format!("key-{i}")).collect();
        let keys: Vec<_> = inventory.iter().map(String::as_str).collect();
        let mut lookup = Lookup::new(keys.iter().copied().chain(keys.iter().copied()));
        let client = fake(|queries, n| Ok(queries.iter().map(|q| page(q, n, false)).collect()));
        let mut cache = BTreeMap::new();
        for key in &keys {
            if cache.contains_key(*key) {
                continue;
            }
            let fill = lookup.fill(key, |k| cache.contains_key(k));
            let fetched = lookup.fetch(&client, &fill, client.deadline, Phase::Discovery);
            for (key, rows) in fetched.resolved {
                cache.insert(key, rows.unwrap());
            }
        }
        assert_eq!(cache.len(), 40);
        assert_eq!(client.calls.borrow().len(), 3);
        let selected = lookup.selected(&keys.iter().copied().collect());
        let fresh = lookup.fetch(&client, &selected, client.deadline, Phase::Revalidation);
        assert_eq!(fresh.resolved.len(), 40);
        for (key, rows) in fresh.resolved {
            assert_ne!(rows.unwrap(), cache[&key]);
        }
        let calls = client.calls.borrow();
        assert_eq!(calls.len(), 6);
        assert_eq!(calls[..3], calls[3..]);
        for (batch, expected) in calls[..3].iter().zip(keys.chunks(16)) {
            assert_eq!(
                batch.iter().map(|q| q.key.as_str()).collect::<Vec<_>>(),
                expected
            );
            assert!(batch.iter().all(|q| q.cursor.is_none()));
        }
        assert_eq!(lookup.stats.discovery_keys, 40);
        assert_eq!(lookup.stats.revalidation_keys, 40);
        assert_eq!(lookup.stats.per_key_lookups, 0);
        assert_eq!(
            lookup.fill(keys[39], |key| key != keys[39] && key != keys[1]),
            [keys[1], keys[39]]
        );
    }

    #[test]
    fn continuations_keep_their_own_cursors_and_drop_partially_refused_keys() {
        let keys = ["first", "second", "third"];
        let client = fake(|queries, n| {
            if n == 1 {
                return Ok(vec![
                    page(&queries[0], 10, true),
                    page(&queries[1], 20, false),
                    page(&queries[2], 30, true),
                ]);
            }
            assert_eq!(queries.len(), 2);
            assert_eq!(queries[0].key, "first");
            assert_eq!(queries[0].cursor, Some(format!("s-{:064x}", 10)));
            assert_eq!(queries[1].key, "third");
            assert_eq!(queries[1].cursor, Some(format!("s-{:064x}", 30)));
            Ok(vec![
                page(&queries[0], 11, false),
                BatchResult {
                    key: queries[1].key.clone(),
                    cursor: queries[1].cursor.clone(),
                    page: None,
                    refusal: Some(KeyRefusal::Invalid),
                },
            ])
        });
        let mut lookup = Lookup::new(keys);
        let fetched = lookup.fetch(&client, &keys, client.deadline, Phase::Discovery);
        let rows: BTreeMap<_, _> = fetched.resolved.into_iter().collect();
        assert_eq!(rows["first"].as_ref().unwrap().len(), 2);
        assert_eq!(rows["second"].as_ref().unwrap().len(), 1);
        assert_eq!(rows["third"].as_ref().unwrap_err().code, "unavailable");
        assert_eq!(lookup.stats.discovery_keys, 3);
        assert_eq!(lookup.stats.discovery_requests, 2);
        assert_eq!(lookup.stats.discovery_pages, 4);
    }

    #[test]
    fn page_limit_rejects_only_the_key_that_needs_another_page() {
        let keys = ["endless", "last-page"];
        let client = fake(|queries, n| {
            Ok(queries
                .iter()
                .map(|q| page(q, n, q.key == "endless" || n < MAX_CANDIDATE_PAGES))
                .collect())
        });
        let mut lookup = Lookup::new(keys);
        let fetched = lookup.fetch(&client, &keys, client.deadline, Phase::Discovery);
        let rows: BTreeMap<_, _> = fetched.resolved.into_iter().collect();
        assert_eq!(client.calls.borrow().len(), 64);
        assert_eq!(rows["endless"].as_ref().unwrap_err().code, "too_large");
        assert_eq!(rows["last-page"].as_ref().unwrap().len(), 64);
    }

    #[test]
    fn unsupported_discards_incomplete_scans_and_lasts_only_one_plan() {
        let keys = ["done", "unfinished"];
        let client = fake(|queries, n| match n {
            1 => Ok(vec![
                page(&queries[0], 1, false),
                page(&queries[1], 1, true),
            ]),
            2 => Err(BatchError::Unsupported(Unsupported::Service)),
            _ => Ok(queries.iter().map(|q| page(q, 3, false)).collect()),
        });
        let mut lookup = Lookup::new(keys);
        let first = lookup.fetch(&client, &keys, client.deadline, Phase::Discovery);
        assert_eq!(first.resolved.len(), 1);
        assert_eq!(first.resolved[0].0, "done");
        assert_eq!(lookup.stats.fallback, Some("service"));
        lookup.fetch(&client, &keys, client.deadline, Phase::Revalidation);
        assert_eq!(client.calls.borrow().len(), 2);
        let mut next = Lookup::new(keys);
        let fresh = next.fetch(&client, &keys, client.deadline, Phase::Discovery);
        assert_eq!(fresh.resolved.len(), 2);
        assert_eq!(client.calls.borrow()[2][1].cursor, None);
        assert!(next.batching());
    }

    #[test]
    fn only_a_throttle_stops_following_requests_and_neither_error_negotiates_fallback() {
        let inventory: Vec<_> = (0..17).map(|i| format!("key-{i}")).collect();
        let keys: Vec<_> = inventory.iter().map(String::as_str).collect();
        for (code, calls) in [("unavailable", 2), ("rate_limited", 1)] {
            let mut lookup = Lookup::new(keys.iter().copied());
            let client = fake(|queries, n| match n {
                1 => Err(BatchError::Call(refusal(code))),
                _ => Ok(vec![page(&queries[0], 1, false)]),
            });
            let fetched = lookup.fetch(&client, &keys, client.deadline, Phase::Revalidation);
            assert_eq!(client.calls.borrow().len(), calls);
            assert!(lookup.batching());
            assert_eq!(fetched.throttled.is_some(), code == "rate_limited");
            assert!(fetched.resolved[..16].iter().all(|(_, r)| r.is_err()));
            if calls == 2 {
                assert!(fetched.resolved[16].1.is_ok());
            } else {
                assert_eq!(fetched.resolved.len(), 16);
            }
        }
    }

    #[test]
    fn expired_budget_starts_no_lookup() {
        let mut lookup = Lookup::new(["key"]);
        let client = fake(|_, _| panic!("called beyond the planner deadline"));
        let fetched = lookup.fetch(&client, &["key"], Instant::now(), Phase::Discovery);
        assert!(fetched.resolved.is_empty());
        assert!(lookup.batching());
        assert!(client.calls.borrow().is_empty());
    }
}

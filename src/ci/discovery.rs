//! Discovery fills vacant batch slots with the next open keys, even when
//! earlier keys need another page. The final veto starts over from scratch.
use crate::pass::{
    BatchError, BatchResult, CallError, Candidate, CandidateQuery, Client, Unsupported,
    MAX_BATCH_KEYS, MAX_CANDIDATE_PAGES,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

pub(super) trait BatchClient {
    // A successful reply has already passed the client's exact echo, order,
    // cardinality and candidate page checks.
    fn batch_candidates(
        &self,
        queries: &[CandidateQuery],
        deadline: Option<Instant>,
    ) -> Result<Vec<BatchResult>, BatchError>;

    fn candidates(&self, key: &str, deadline: Instant) -> Result<Vec<Candidate>, CallError>;

    fn now(&self) -> Instant {
        Instant::now()
    }

    fn pause_for_retry(&self, start: Instant, end: Instant) -> bool {
        crate::pass::pause_for_batch_retry(start, end)
    }
}

impl BatchClient for Client {
    fn batch_candidates(
        &self,
        queries: &[CandidateQuery],
        deadline: Option<Instant>,
    ) -> Result<Vec<BatchResult>, BatchError> {
        Client::batch_candidates(self, queries, deadline)
    }

    fn candidates(&self, key: &str, deadline: Instant) -> Result<Vec<Candidate>, CallError> {
        Client::candidates(self, key, Some(deadline))
    }
}

#[derive(Default)]
struct LookupStats {
    fallback: Option<&'static str>,
    discovery_requests: usize,
    discovery_keys: usize,
    discovery_pages: usize,
    revalidation_requests: usize,
    revalidation_keys: usize,
    per_key_lookups: usize,
    // Unlike discovery_keys (the batch counter), this includes keys first
    // seen after negotiating a legacy transport.
    listed: usize,
    complete: usize,
    refused: usize,
    // Time spent inside `fetch`, by phase, as the client's clock reads it. It
    // is not part of `report`, so the plan report and the counter line that
    // copies it stay exactly as they were.
    discovery_time: Duration,
    revalidation_time: Duration,
}

#[derive(Default)]
pub(super) struct Lookup<'a> {
    inventory: Vec<&'a str>,
    position: BTreeMap<&'a str, Position>,
    partial: BTreeMap<String, Scan>,
    revalidating: bool,
    access_failed: bool,
    stats: LookupStats,
}

struct Position {
    index: usize,
    requested: bool,
    resolved: bool,
}

struct Scan {
    cursor: String,
    pages: usize,
    rows: Vec<Candidate>,
}

type Resolution = (String, Result<Vec<Candidate>, CallError>);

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
                Position {
                    index,
                    requested: false,
                    resolved: false,
                }
            });
        }
        lookup
    }

    // Only the protocol negotiation, access decision and counters survive.
    // A selected key can first occur in a leg that did not pass discovery,
    // so order these reads by first use, not by the original inventory.
    pub fn begin_revalidation<'b>(&mut self, keys: impl IntoIterator<Item = &'b str>) {
        let mut fresh = Self::new(
            keys.into_iter()
                .map(|key| self.inventory[self.position[key].index]),
        );
        fresh.stats = std::mem::take(&mut self.stats);
        fresh.access_failed = self.access_failed;
        fresh.revalidating = true;
        *self = fresh;
    }

    // Only fill a batch once a leg actually needs a lookup. Wrap to earlier
    // unsettled keys, but always send the batch in inventory order.
    pub fn fill(&self, needed: &str, settled: impl Fn(&str) -> bool) -> Vec<&'a str> {
        let start = self.position[needed].index;
        // A required continuation can carry one more page for nearby
        // scans. Never start a request just to drain speculative pages.
        let continuing = self.partial.contains_key(needed);
        let mut keys: Vec<_> = self.inventory[start..]
            .iter()
            .chain(&self.inventory[..start])
            .copied()
            .filter(|key| self.partial.contains_key(*key) == continuing && !settled(key))
            .take(MAX_BATCH_KEYS)
            .collect();
        keys.sort_unstable_by_key(|key| self.position[*key].index);
        keys
    }

    // Count every batch request, but each key only once per phase. A
    // refused speculative key may be submitted again on a later demand.
    fn count_request(&mut self, queries: &[CandidateQuery]) {
        let mut starts = 0;
        for query in queries {
            let position = self
                .position
                .get_mut(query.key.as_str())
                .expect("inventory key");
            if !position.requested {
                starts += 1;
                position.requested = true;
            }
        }
        if self.revalidating {
            self.stats.revalidation_requests += 1;
            self.stats.revalidation_keys += starts;
        } else {
            self.stats.discovery_requests += 1;
            self.stats.discovery_keys += starts;
            self.stats.listed += starts;
        }
    }

    fn legacy(
        &mut self,
        client: &impl BatchClient,
        needed: &str,
        deadline: Instant,
        probe_service: bool,
    ) -> Result<Vec<Resolution>, &'static str> {
        if client.now() >= deadline {
            return Err("budget exhausted");
        }
        self.stats.per_key_lookups += 1;
        if !self.revalidating && !self.position[needed].requested {
            self.stats.listed += 1;
        }
        let rows = client.candidates(needed, deadline);
        if client.now() >= deadline {
            return Err("budget exhausted");
        }
        // An empty 404 can also be a denied tenant on an older service.
        // Only a successful demand read establishes the legacy contract.
        if probe_service {
            if rows.is_ok() {
                self.stats.fallback = Some("service");
            } else {
                self.access_failed = true;
            }
        }
        Ok(vec![(needed.to_owned(), rows)])
    }

    // The wall time of every read, whatever its outcome: pages, retries and
    // their pause, and per-key reads after a fallback. Only `begin_revalidation`
    // changes the phase, and it never runs inside a read.
    pub fn fetch(
        &mut self,
        client: &impl BatchClient,
        needed: &str,
        settled: impl Fn(&str) -> bool,
        deadline: Instant,
    ) -> Result<Vec<Resolution>, &'static str> {
        let revalidating = self.revalidating;
        let start = client.now();
        let keys = self.fill(needed, settled);
        let result = self.fetch_untimed(client, needed, keys, deadline);
        let spent = client.now().saturating_duration_since(start);
        let total = if revalidating {
            &mut self.stats.revalidation_time
        } else {
            &mut self.stats.discovery_time
        };
        *total = total.saturating_add(spent);
        result
    }

    // Drain the demanded prefix, carrying nearby open scans on each read.
    // Return *all* terminal replies, including those received before a stop.
    // An unfinished key never supplies candidate rows to the planner.
    pub fn complete<'b>(
        &mut self,
        client: &impl BatchClient,
        keys: impl IntoIterator<Item = &'b str>,
        deadline: Instant,
        disqualifies: impl Fn(&str, &Result<Vec<Candidate>, CallError>) -> bool,
    ) -> (Vec<Resolution>, Result<(), &'static str>) {
        let mut finished = Vec::new();
        for needed in keys {
            while !self.position[needed].resolved {
                let start = client.now();
                let index = self.position[needed].index;
                let mut batch: Vec<_> = self.inventory[index..]
                    .iter()
                    .chain(&self.inventory[..index])
                    .copied()
                    .filter(|key| !self.position[key].resolved)
                    .take(MAX_BATCH_KEYS)
                    .collect();
                batch.sort_unstable_by_key(|key| self.position[*key].index);
                let response = self.fetch_untimed(client, needed, batch, deadline);
                self.stats.discovery_time += client.now().saturating_duration_since(start);
                let rows = match response {
                    Ok(rows) => rows,
                    Err(stop) => return (finished, Err(stop)),
                };
                let mut dead = false;
                for (key, result) in rows {
                    self.position.get_mut(key.as_str()).unwrap().resolved = true;
                    dead |= disqualifies(&key, &result);
                    let limited = matches!(&result, Err(error) if error.code == "rate_limited");
                    if result.is_ok() {
                        self.stats.complete += 1;
                    } else {
                        self.stats.refused += 1;
                    }
                    finished.push((key, result));
                    if limited || self.access_failed {
                        return (finished, Err("hosted pass service unavailable"));
                    }
                }
                // Retain other terminal results and cursors from this reply,
                // but never demand another page for a disqualified leg.
                if dead {
                    return (finished, Ok(()));
                }
            }
        }
        (finished, Ok(()))
    }

    pub fn reach(&self) -> Value {
        let stats = &self.stats;
        json!({
            "listed": stats.listed, "complete": stats.complete, "refused": stats.refused,
            "incomplete": stats.listed - stats.complete - stats.refused,
        })
    }

    // Time spent in reads so far: (discovery, revalidation).
    pub fn time(&self) -> (Duration, Duration) {
        (self.stats.discovery_time, self.stats.revalidation_time)
    }

    // Discovery retries only a marked admission refusal. A fresh veto check
    // may also retry a plain throttle, but only for the required key, once,
    // with the original cursor and transfer deadline.
    fn fetch_untimed(
        &mut self,
        client: &impl BatchClient,
        needed: &str,
        keys: Vec<&'a str>,
        deadline: Instant,
    ) -> Result<Vec<Resolution>, &'static str> {
        if client.now() >= deadline {
            return Err("budget exhausted");
        }
        if self.access_failed {
            return Err("hosted pass service unavailable");
        }
        if self.stats.fallback.is_some() {
            return self.legacy(client, needed, deadline, false);
        }
        // Leave each scan in place until its own response arrives. A
        // narrower retry must not lose the other keys' cursors or rows.
        let mut queries: Vec<_> = keys
            .into_iter()
            .map(|key| CandidateQuery {
                key: key.to_owned(),
                cursor: self.partial.get(key).map(|scan| scan.cursor.clone()),
                environment: None,
            })
            .collect();
        let first = self.stats.discovery_requests == 0 && self.stats.revalidation_requests == 0;
        let start = client.now();
        if start >= deadline {
            return Err("budget exhausted");
        }
        let end = deadline.min(start + Duration::from_secs(5));
        self.count_request(&queries);
        let mut response = client.batch_candidates(&queries, Some(end));
        if matches!(&response, Err(BatchError::Call(e)) if e.code == "admission_limited"
            || (self.revalidating && e.code == "rate_limited"))
        {
            queries.retain(|q| q.key == needed);
            // Do not downgrade or resend speculative keys on a failed retry.
            response =
                if client.now() < end && client.pause_for_retry(start, end) && client.now() < end {
                    self.count_request(&queries);
                    match client.batch_candidates(&queries, Some(end)) {
                        Ok(rows)
                            if client.now() < end
                                && rows.first().is_some_and(|r| r.page.is_some()) =>
                        {
                            Ok(rows)
                        }
                        _ => Err(BatchError::Call(refusal("rate_limited"))),
                    }
                } else {
                    Err(BatchError::Call(refusal("rate_limited")))
                };
        }
        if client.now() >= deadline {
            return Err("budget exhausted");
        }
        if client.now() >= end && !matches!(&response, Err(BatchError::Call(_))) {
            response = Err(BatchError::Call(refusal("unavailable")));
        }
        let results = match response {
            Ok(results) => results,
            Err(BatchError::Unsupported(Unsupported::Service)) => {
                self.partial.clear();
                return self.legacy(client, needed, deadline, true);
            }
            Err(BatchError::Unsupported(Unsupported::LegacyEof)) if !first => {
                // A relay that has already answered a request may have paid
                // for these reads. A lost response is not a version signal.
                return Ok(self.reject(queries, "unavailable"));
            }
            Err(BatchError::Unsupported(Unsupported::Relay | Unsupported::LegacyEof)) => {
                self.stats.fallback = Some("relay");
                self.partial.clear();
                return self.legacy(client, needed, deadline, false);
            }
            Err(BatchError::Call(error)) if error.code == "rate_limited" => {
                self.partial.remove(needed);
                return Ok(vec![(needed.to_owned(), Err(error))]);
            }
            Err(BatchError::Call(error)) => return Ok(self.reject(queries, &error.code)),
        };
        let mut resolved = Vec::with_capacity(results.len());
        for result in results {
            let previous = self.partial.remove(&result.key);
            let Some(page) = result.page else {
                resolved.push((result.key, Err(refusal("unavailable"))));
                continue;
            };
            if !self.revalidating {
                self.stats.discovery_pages += 1;
            }
            let (pages, mut rows) = previous.map(|s| (s.pages, s.rows)).unwrap_or_default();
            let pages = pages + 1;
            if pages == MAX_CANDIDATE_PAGES && page.next_cursor.is_some() {
                resolved.push((result.key, Err(refusal("too_large"))));
                continue;
            }
            if rows.is_empty() {
                rows = page.candidates;
            } else {
                rows.extend(page.candidates);
            }
            match page.next_cursor {
                Some(cursor) => {
                    self.partial.insert(
                        result.key,
                        Scan {
                            cursor,
                            pages,
                            rows,
                        },
                    );
                }
                None => resolved.push((result.key, Ok(rows))),
            }
        }
        Ok(resolved)
    }

    fn reject(&mut self, queries: Vec<CandidateQuery>, code: &str) -> Vec<Resolution> {
        queries
            .into_iter()
            .map(|q| {
                self.partial.remove(&q.key);
                (q.key, Err(refusal(code)))
            })
            .collect()
    }

    pub fn report(&self, refused_keys: usize, throttled: bool) -> Value {
        json!({
            "mode": if self.stats.fallback.is_none() { "batch" } else { "per_key" },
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
    use std::cell::{Cell, RefCell};

    struct Fake<F> {
        answer: F,
        calls: RefCell<Vec<Vec<CandidateQuery>>>,
        legacy: RefCell<Vec<String>>,
        denied: bool,
        pauses: Cell<usize>,
        start: Instant,
        deadline: Instant,
    }

    fn fake<F>(answer: F) -> Fake<F>
    where
        F: Fn(&[CandidateQuery], usize) -> Result<Vec<BatchResult>, BatchError>,
    {
        let start = Instant::now();
        Fake {
            answer,
            calls: RefCell::default(),
            legacy: RefCell::default(),
            denied: false,
            pauses: Cell::new(0),
            start,
            deadline: start + Duration::from_secs(60),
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
            assert_eq!(
                deadline,
                Some(self.deadline.min(self.start + Duration::from_secs(5)))
            );
            let mut calls = self.calls.borrow_mut();
            calls.push(queries.to_vec());
            (self.answer)(queries, calls.len())
        }

        fn candidates(&self, key: &str, deadline: Instant) -> Result<Vec<Candidate>, CallError> {
            assert_eq!(deadline, self.deadline);
            self.legacy.borrow_mut().push(key.to_owned());
            if self.denied {
                Err(refusal("unavailable"))
            } else {
                Ok(Vec::new())
            }
        }

        fn now(&self) -> Instant {
            self.start
        }

        fn pause_for_retry(&self, start: Instant, end: Instant) -> bool {
            assert_eq!(start, self.start);
            assert_eq!(end, self.deadline.min(start + Duration::from_secs(5)));
            self.pauses.set(self.pauses.get() + 1);
            true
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
    fn discovery_mixes_pages_with_new_keys_and_limits_only_the_endless_scan() {
        let names: Vec<_> = (0..34).map(|i| i.to_string()).collect();
        let keys = || names.iter().map(String::as_str);
        let client = fake(|queries, n| {
            if n <= 3 {
                assert_eq!(queries.len(), if n == 3 { 6 } else { MAX_BATCH_KEYS });
                if n > 1 {
                    assert!(queries[0].cursor.is_some() && queries[1].cursor.is_some());
                    assert!(queries[2..].iter().all(|q| q.cursor.is_none()));
                }
            }
            Ok(queries
                .iter()
                .map(|q| page(q, n, q.key == "0" || (q.key == "1" && n < 3)))
                .collect())
        });
        let mut lookup = Lookup::new(keys());
        let (rows, status) = lookup.complete(&client, keys(), client.deadline, |_, _| false);
        status.unwrap();
        let by_key: BTreeMap<_, _> = rows.into_iter().collect();
        assert_eq!(by_key["0"].as_ref().unwrap_err().code, "too_large");
        assert_eq!(by_key["1"].as_ref().unwrap().len(), 3);
        assert_eq!(by_key["2"].as_ref().unwrap().len(), 1);
        assert_eq!(client.calls.borrow().len(), MAX_CANDIDATE_PAGES);
        assert_eq!(
            lookup.reach(),
            json!({"listed":34,"complete":33,"refused":1,"incomplete":0})
        );
    }

    #[test]
    fn discovery_retry_preserves_other_scans_and_returns_early_results_before_a_stop() {
        let client = fake(|q, n| match n {
            1 => Ok(vec![page(&q[0], 1, true), page(&q[1], 1, true)]),
            2 => Err(BatchError::Call(refusal("admission_limited"))),
            3 | 4 => {
                assert_eq!(q.len(), 1);
                assert_eq!(q[0].key, if n == 3 { "a" } else { "b" });
                assert_eq!(q[0].cursor, Some(format!("s-{:064x}", 1)));
                Ok(vec![page(&q[0], 2, false)])
            }
            _ => panic!("unexpected request"),
        });
        let mut lookup = Lookup::new(["a", "b"]);
        let (rows, status) = lookup.complete(&client, ["a", "b"], client.deadline, |_, _| false);
        status.unwrap();
        assert_eq!(
            rows.iter()
                .map(|r| r.1.as_ref().unwrap().len())
                .collect::<Vec<_>>(),
            [2, 2]
        );

        let client = clocked(&[1, 4], |q, n| {
            Ok(q.iter()
                .map(|query| page(query, n, query.key == "b"))
                .collect())
        });
        let mut lookup = Lookup::new(["a", "b"]);
        let deadline = client.start + ms(5);
        let (rows, status) = lookup.complete(&client, ["a", "b"], deadline, |_, _| false);
        assert_eq!(status, Err("budget exhausted"));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "a");
        assert_eq!(
            lookup.reach(),
            json!({"listed":2,"complete":1,"refused":0,"incomplete":1})
        );
        assert_eq!(lookup.time().0, ms(5));
        assert_eq!(
            lookup.complete(&client, ["b"], deadline, |_, _| false).1,
            Err("budget exhausted")
        );
        assert_eq!(client.calls.get(), 2);
    }

    #[test]
    fn a_cold_command_stops_its_leg_without_losing_other_terminal_rows_or_cursors() {
        let client = fake(|queries, n| {
            assert_eq!(n, 1, "cold leg kept paging");
            let mut cold = page(&queries[0], 1, false);
            cold.page.as_mut().unwrap().candidates.clear();
            Ok(vec![
                cold,
                page(&queries[1], 2, true),
                page(&queries[2], 3, false),
            ])
        });
        let mut lookup = Lookup::new(["cold", "paging", "next"]);
        let (rows, status) =
            lookup.complete(&client, ["cold", "paging"], client.deadline, |key, rows| {
                key == "cold" && rows.as_ref().unwrap().is_empty()
            });
        status.unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].0, "next");
        assert_eq!(rows[1].1.as_ref().unwrap().len(), 1);
        assert_eq!(lookup.partial["paging"].cursor, format!("s-{:064x}", 2));
        assert_eq!(
            lookup.reach(),
            json!({"listed":3,"complete":2,"refused":0,"incomplete":1})
        );
        let (rows, status) = lookup.complete(&client, ["next"], client.deadline, |_, _| false);
        status.unwrap();
        assert!(rows.is_empty());
        assert_eq!(client.calls.borrow().len(), 1);
    }

    #[test]
    fn forty_keys_take_three_lazy_batches_then_three_fresh_batches() {
        let inventory: Vec<_> = (0..40).map(|i| format!("key-{i}")).collect();
        let keys: Vec<_> = inventory.iter().map(String::as_str).collect();
        let mut lookup = Lookup::new(keys.iter().copied().chain(keys.iter().copied()));
        let client = fake(|queries, n| Ok(queries.iter().map(|q| page(q, n, false)).collect()));
        let collect = |lookup: &mut Lookup<'_>| {
            let mut cache = BTreeMap::new();
            for key in &keys {
                if cache.contains_key(*key) {
                    continue;
                }
                let fetched = lookup
                    .fetch(&client, key, |k| cache.contains_key(k), client.deadline)
                    .unwrap();
                for (key, rows) in fetched {
                    cache.insert(key, rows.unwrap());
                }
            }
            cache
        };
        let cache = collect(&mut lookup);
        assert_eq!(cache.len(), 40);
        assert_eq!(client.calls.borrow().len(), 3);
        lookup.begin_revalidation(keys.iter().copied());
        let fresh = collect(&mut lookup);
        assert_eq!(fresh.len(), 40);
        for (key, rows) in fresh {
            assert_ne!(rows, cache[&key]);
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
    fn continuations_share_a_demanded_read_and_a_refusal_discards_only_its_own_pages() {
        let keys = ["first", "second", "third"];
        let client = fake(|q, n| match n {
            1 => Ok(vec![
                page(&q[0], 10, true),
                page(&q[1], 20, false),
                page(&q[2], 30, true),
            ]),
            2 => {
                assert_eq!(q.len(), 2);
                assert_eq!(q[0].key, "first");
                assert_eq!(q[0].cursor, Some(format!("s-{:064x}", 10)));
                assert_eq!(q[1].key, "third");
                assert_eq!(q[1].cursor, Some(format!("s-{:064x}", 30)));
                Ok(vec![
                    page(&q[0], 11, false),
                    BatchResult {
                        key: q[1].key.clone(),
                        cursor: q[1].cursor.clone(),
                        page: None,
                        refusal: Some(KeyRefusal::Invalid),
                    },
                ])
            }
            _ => panic!("unexpected request"),
        });
        let mut lookup = Lookup::new(keys);
        let mut read = |key| {
            lookup
                .fetch(&client, key, |_| false, client.deadline)
                .unwrap()
        };
        let second = read("second");
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].0, "second");
        assert_eq!(client.calls.borrow().len(), 1);
        let first = read("first");
        assert_eq!(first[0].1.as_ref().unwrap().len(), 2);
        assert_eq!(client.calls.borrow().len(), 2);
        assert_eq!(first[1].0, "third");
        assert_eq!(first[1].1.as_ref().unwrap_err().code, "unavailable");
        assert!(lookup.partial.is_empty());
        assert_eq!(lookup.stats.discovery_keys, 3);
        assert_eq!(lookup.stats.discovery_pages, 4);
    }

    #[test]
    fn revalidation_uses_first_needed_order_and_never_inherits_pending_pages() {
        let mut lookup = Lookup::new(["a", "b", "c"]);
        let client = fake(|queries, n| {
            Ok(queries
                .iter()
                .map(|q| page(q, n, n == 1 && q.key != "b"))
                .collect())
        });
        let discovery = lookup
            .fetch(&client, "b", |_| false, client.deadline)
            .unwrap();
        assert_eq!(discovery.len(), 1);
        lookup.begin_revalidation(["c", "a", "c"]);
        let fresh = lookup
            .fetch(&client, "c", |_| false, client.deadline)
            .unwrap();
        assert_eq!(fresh.len(), 2);
        let calls = client.calls.borrow();
        assert_eq!(calls[1][0].key, "c");
        assert_eq!(calls[1][1].key, "a");
        assert!(calls[1].iter().all(|q| q.cursor.is_none()));
        assert!(fresh
            .iter()
            .all(|(_, rows)| rows.as_ref().unwrap().len() == 1));
    }

    #[test]
    fn page_limit_rejects_only_the_key_that_needs_another_page() {
        let mut lookup = Lookup::new(["endless", "last-page"]);
        let client = fake(|queries, _| {
            Ok(queries
                .iter()
                .map(|q| {
                    let n = q
                        .cursor
                        .as_ref()
                        .map_or(1, |s| usize::from_str_radix(&s[2..], 16).unwrap() + 1);
                    page(q, n, q.key == "endless" || n < MAX_CANDIDATE_PAGES)
                })
                .collect())
        });
        for _ in 1..MAX_CANDIDATE_PAGES {
            assert!(lookup
                .fetch(&client, "endless", |_| false, client.deadline)
                .unwrap()
                .is_empty());
        }
        let mut results: BTreeMap<_, _> = lookup
            .fetch(&client, "endless", |_| false, client.deadline)
            .unwrap()
            .into_iter()
            .collect();
        assert_eq!(
            results.remove("endless").unwrap().unwrap_err().code,
            "too_large"
        );
        assert_eq!(results.remove("last-page").unwrap().unwrap().len(), 64);
        assert_eq!(client.calls.borrow().len(), 64);
    }

    #[test]
    fn four_pages_for_sixteen_keys_cost_four_requests_per_phase() {
        let inventory: Vec<_> = (0..16).map(|n| format!("key-{n}")).collect();
        let keys = || inventory.iter().map(String::as_str);
        let mut lookup = Lookup::new(keys());
        let client = fake(|queries, n| {
            let round = (n - 1) % 4;
            assert_eq!(queries.len(), 16);
            Ok(queries
                .iter()
                .enumerate()
                .map(|(i, q)| {
                    assert_eq!(q.key, inventory[i]);
                    let previous = i * 10 + round;
                    assert_eq!(q.cursor, (round > 0).then(|| format!("s-{previous:064x}")));
                    page(q, previous + 1, round < 3)
                })
                .collect())
        });
        for phase in 0..2 {
            if phase == 1 {
                lookup.begin_revalidation(keys());
            }
            for round in 1..=4 {
                let rows = lookup
                    .fetch(&client, "key-0", |_| false, client.deadline)
                    .unwrap();
                if round < 4 {
                    assert!(rows.is_empty());
                } else {
                    assert_eq!(rows.len(), 16);
                    for (i, (_, r)) in rows.into_iter().enumerate() {
                        let signatures: Vec<_> =
                            r.unwrap().into_iter().map(|c| c.pass.signature).collect();
                        assert_eq!(
                            signatures,
                            (1..=4)
                                .map(|v| format!("s-{:064x}", i * 10 + v))
                                .collect::<Vec<_>>()
                        );
                    }
                }
            }
        }
        assert_eq!(lookup.stats.discovery_requests, 4);
        assert_eq!(lookup.stats.revalidation_requests, 4);
        assert_eq!(lookup.stats.discovery_pages, 64);
    }

    #[test]
    fn narrowed_retry_keeps_the_other_continuation_intact() {
        let client = fake(|q, n| match n {
            1 => Ok(vec![page(&q[0], 10, true), page(&q[1], 20, true)]),
            2 => {
                assert_eq!(q.len(), 2);
                Err(BatchError::Call(refusal("admission_limited")))
            }
            3 | 4 => {
                assert_eq!(q.len(), 1);
                let (key, cursor) = if n == 3 {
                    ("second", 20)
                } else {
                    ("first", 10)
                };
                assert_eq!(q[0].key, key);
                assert_eq!(q[0].cursor, Some(format!("s-{cursor:064x}")));
                Ok(vec![page(&q[0], cursor + 1, false)])
            }
            _ => panic!("unexpected request"),
        });
        let mut lookup = Lookup::new(["first", "second"]);
        assert!(lookup
            .fetch(&client, "second", |_| false, client.deadline)
            .unwrap()
            .is_empty());
        for key in ["second", "first"] {
            let rows = lookup
                .fetch(&client, key, |_| false, client.deadline)
                .unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].0, key);
            assert_eq!(rows[0].1.as_ref().unwrap().len(), 2);
        }
        assert_eq!(client.pauses.get(), 1);
        assert_eq!(lookup.stats.discovery_keys, 2);
        assert!(lookup.partial.is_empty());
    }

    #[test]
    fn only_the_first_eof_negotiates_legacy_and_explicit_relay_refusal_still_works() {
        let keys = ["a", "b"];
        let client = fake(|q, n| match n {
            1 | 3 => Err(BatchError::Unsupported(Unsupported::LegacyEof)),
            2 => Ok(vec![page(&q[0], 1, true), page(&q[1], 1, true)]),
            _ => Err(BatchError::Unsupported(Unsupported::Relay)),
        });
        let mut legacy = Lookup::new(keys);
        legacy
            .fetch(&client, "a", |_| false, client.deadline)
            .unwrap();
        assert_eq!(legacy.stats.fallback, Some("relay"));
        let mut next = Lookup::new(keys);
        let mut read = |key| {
            next.fetch(&client, key, |_| false, client.deadline)
                .unwrap()
        };
        assert!(read("a").is_empty());
        assert_eq!(read("a")[0].1.as_ref().unwrap_err().code, "unavailable");
        assert_eq!(client.legacy.borrow().as_slice(), ["a"]);
        assert!(read("b")[0].1.is_ok());
        assert_eq!(next.stats.fallback, Some("relay"));
        assert_eq!(client.legacy.borrow().as_slice(), ["a", "b"]);
    }

    #[test]
    fn a_prior_error_also_rules_out_legacy_eof_fallback() {
        let client = fake(|_, n| match n {
            1 => Err(BatchError::Call(refusal("unavailable"))),
            _ => Err(BatchError::Unsupported(Unsupported::LegacyEof)),
        });
        let mut lookup = Lookup::new(["a", "b"]);
        for key in ["a", "b"] {
            let rows = lookup
                .fetch(&client, key, |k| k != key, client.deadline)
                .unwrap();
            assert_eq!(rows[0].1.as_ref().unwrap_err().code, "unavailable");
        }
        assert!(client.legacy.borrow().is_empty());
        assert_eq!(lookup.stats.fallback, None);
    }

    #[test]
    fn an_ambiguous_service_refusal_needs_a_successful_legacy_read() {
        for denied in [true, false] {
            let mut lookup = Lookup::new(["other", "needed"]);
            let mut client = fake(|_, _| Err(BatchError::Unsupported(Unsupported::Service)));
            client.denied = denied;
            let probe = lookup
                .fetch(&client, "needed", |_| false, client.deadline)
                .unwrap();
            assert_eq!(probe.len(), 1);
            assert_eq!(probe[0].0, "needed");
            assert_eq!(probe[0].1.is_err(), denied);
            let next = lookup.fetch(&client, "other", |_| false, client.deadline);
            assert_eq!(client.calls.borrow().len(), 1);
            if denied {
                assert_eq!(next.unwrap_err(), "hosted pass service unavailable");
                assert_eq!(lookup.stats.fallback, None);
                assert_eq!(client.legacy.borrow().as_slice(), ["needed"]);
            } else {
                assert!(next.unwrap()[0].1.is_ok());
                assert_eq!(lookup.stats.fallback, Some("service"));
                assert_eq!(client.legacy.borrow().as_slice(), ["needed", "other"]);
            }
        }
    }

    #[test]
    fn only_a_marked_refusal_retries_only_the_demanded_key_and_cursor() {
        let client = fake(|q, n| match n {
            1 | 3 => Err(BatchError::Call(refusal("admission_limited"))),
            _ => Ok(vec![page(&q[0], n, n == 2)]),
        });
        let mut lookup = Lookup::new(["other", "needed"]);
        let first = lookup
            .fetch(&client, "needed", |_| false, client.deadline)
            .unwrap();
        assert!(first.is_empty());
        let rows = lookup
            .fetch(&client, "needed", |_| false, client.deadline)
            .unwrap();
        assert_eq!(rows[0].1.as_ref().unwrap().len(), 2);
        let other = lookup
            .fetch(&client, "other", |k| k == "needed", client.deadline)
            .unwrap();
        assert_eq!(other[0].0, "other");
        let calls = client.calls.borrow();
        assert_eq!(calls[0].len(), 2);
        assert_eq!(calls[1].as_slice(), &calls[0][1..]);
        assert_eq!(calls[2], calls[3]);
        assert_eq!(calls[2][0].cursor, Some(format!("s-{:064x}", 2)));
        assert_eq!(client.pauses.get(), 2);
        assert_eq!(lookup.stats.discovery_requests, 5);
        assert_eq!(lookup.stats.discovery_keys, 2);
    }

    #[test]
    fn an_unmarked_throttle_or_failed_retry_never_replays_a_batch() {
        for code in ["rate_limited", "admission_limited"] {
            for failure in ["rate_limited", "unavailable", "eof"] {
                let mut client = fake(|_, n| match (n, failure) {
                    (1, _) => Err(BatchError::Call(refusal(code))),
                    (_, "eof") => Err(BatchError::Unsupported(Unsupported::LegacyEof)),
                    _ => Err(BatchError::Call(refusal(failure))),
                });
                client.deadline = client.start + Duration::from_secs(1);
                let mut lookup = Lookup::new(["a", "b"]);
                let rows = lookup
                    .fetch(&client, "b", |_| false, client.deadline)
                    .unwrap();
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].0, "b");
                assert_eq!(rows[0].1.as_ref().unwrap_err().code, "rate_limited");
                let retries = usize::from(code == "admission_limited");
                assert_eq!(client.pauses.get(), retries);
                assert_eq!(client.calls.borrow().len(), 1 + retries);
                assert!(client.legacy.borrow().is_empty());
                assert_eq!(lookup.stats.fallback, None);
            }
        }
    }

    #[test]
    fn fresh_checks_retry_just_the_needed_key_once_on_a_plain_throttle() {
        for recover in [false, true] {
            let client = fake(|queries, n| {
                if recover && n == 2 {
                    Ok(vec![page(&queries[0], 1, false)])
                } else {
                    Err(BatchError::Call(refusal("rate_limited")))
                }
            });
            let mut lookup = Lookup::new(["a", "b"]);
            lookup.begin_revalidation(["a", "b"]);
            let rows = lookup
                .fetch(&client, "b", |_| false, client.deadline)
                .unwrap();
            let calls = client.calls.borrow();
            assert_eq!(calls.len(), 2);
            assert_eq!(calls[0].len(), 2);
            assert_eq!(calls[1].as_slice(), &calls[0][1..]);
            assert_eq!(client.pauses.get(), 1);
            assert!(client.legacy.borrow().is_empty());
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].0, "b");
            if recover {
                assert_eq!(rows[0].1.as_ref().unwrap().len(), 1);
            } else {
                assert_eq!(rows[0].1.as_ref().unwrap_err().code, "rate_limited");
            }
        }
    }

    #[test]
    fn a_pause_that_uses_the_refresh_deadline_issues_no_second_read() {
        let mut client = clocked(&[10], |_, _| Err(BatchError::Call(refusal("rate_limited"))));
        client.pause_ms = 100;
        let mut lookup = Lookup::new(["a"]);
        lookup.begin_revalidation(["a"]);
        let result = lookup.fetch(&client, "a", |_| false, client.start + ms(100));
        assert_eq!(result.unwrap_err(), "budget exhausted");
        assert_eq!(client.calls.get(), 1);
    }

    #[test]
    fn expired_budget_starts_no_lookup() {
        let mut lookup = Lookup::new(["key"]);
        let client = fake(|_, _| panic!("called beyond the planner deadline"));
        let fetched = lookup.fetch(&client, "key", |_| false, client.start);
        assert_eq!(fetched.unwrap_err(), "budget exhausted");
        assert!(client.calls.borrow().is_empty());
    }

    // A clock that moves only when the fake service spends time, so every
    // duration below is exact. Batch request n costs `costs[n - 1]`; a per-key
    // read and the pause before a retry have one price each.
    struct Clocked<F> {
        answer: F,
        start: Instant,
        clock: Cell<Instant>,
        costs: Vec<u64>,
        calls: Cell<usize>,
        per_key_ms: u64,
        pause_ms: u64,
    }

    fn clocked<F>(costs: &[u64], answer: F) -> Clocked<F>
    where
        F: Fn(&[CandidateQuery], usize) -> Result<Vec<BatchResult>, BatchError>,
    {
        let start = Instant::now();
        Clocked {
            answer,
            start,
            clock: Cell::new(start),
            costs: costs.to_vec(),
            calls: Cell::new(0),
            per_key_ms: 0,
            pause_ms: 0,
        }
    }

    impl<F> Clocked<F> {
        fn spend(&self, ms: u64) {
            self.clock.set(self.clock.get() + Duration::from_millis(ms));
        }

        fn deadline(&self) -> Instant {
            self.start + Duration::from_secs(60)
        }
    }

    impl<F> BatchClient for Clocked<F>
    where
        F: Fn(&[CandidateQuery], usize) -> Result<Vec<BatchResult>, BatchError>,
    {
        fn batch_candidates(
            &self,
            queries: &[CandidateQuery],
            _: Option<Instant>,
        ) -> Result<Vec<BatchResult>, BatchError> {
            let n = self.calls.get() + 1;
            self.calls.set(n);
            self.spend(self.costs[n - 1]);
            (self.answer)(queries, n)
        }

        fn candidates(&self, _: &str, _: Instant) -> Result<Vec<Candidate>, CallError> {
            self.spend(self.per_key_ms);
            Ok(Vec::new())
        }

        fn now(&self) -> Instant {
            self.clock.get()
        }

        fn pause_for_retry(&self, _: Instant, _: Instant) -> bool {
            self.spend(self.pause_ms);
            true
        }
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn each_phase_keeps_the_wall_time_of_its_own_reads() {
        // Discovery pages "a" in two reads of 120 and 70 ms. Revalidation
        // starts over and reads it once, in 30 ms.
        let client = clocked(&[120, 70, 30], |queries, n| {
            Ok(queries.iter().map(|q| page(q, n, n == 1)).collect())
        });
        let mut lookup = Lookup::new(["a"]);
        assert_eq!(lookup.time(), (Duration::ZERO, Duration::ZERO));
        let read = |lookup: &mut Lookup<'_>| {
            lookup
                .fetch(&client, "a", |_| false, client.deadline())
                .unwrap()
        };
        assert!(read(&mut lookup).is_empty());
        assert_eq!(lookup.time(), (ms(120), Duration::ZERO));
        assert_eq!(read(&mut lookup).len(), 1);
        assert_eq!(lookup.time(), (ms(190), Duration::ZERO));
        lookup.begin_revalidation(["a"]);
        assert_eq!(lookup.time(), (ms(190), Duration::ZERO));
        assert_eq!(read(&mut lookup).len(), 1);
        assert_eq!(lookup.time(), (ms(190), ms(30)));
        // The counters that were already reported are untouched by timing.
        assert_eq!(
            lookup.report(0, false).to_string(),
            concat!(
                r#"{"discovery_keys":1,"discovery_pages":2,"discovery_requests":2,"#,
                r#""fallback":null,"mode":"batch","per_key_lookups":0,"refused_keys":0,"#,
                r#""revalidation_keys":1,"revalidation_requests":1,"throttled":false}"#
            )
        );
    }

    #[test]
    fn a_retry_and_its_pause_belong_to_the_read_that_needed_them() {
        // The first request is refused after 50 ms, the pause takes 40 ms and
        // the narrower retry 60 ms.
        let mut client = clocked(&[50, 60], |queries, n| match n {
            1 => Err(BatchError::Call(refusal("admission_limited"))),
            _ => Ok(vec![page(&queries[0], n, false)]),
        });
        client.pause_ms = 40;
        let mut lookup = Lookup::new(["other", "needed"]);
        let rows = lookup
            .fetch(&client, "needed", |_| false, client.deadline())
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(client.calls.get(), 2);
        assert_eq!(lookup.time(), (ms(150), Duration::ZERO));
    }

    #[test]
    fn per_key_reads_after_a_fallback_are_timed_like_pages() {
        // The refused batch costs 20 ms. Each per-key read costs 80 ms, and
        // once the relay has refused batches nothing tries one again.
        let mut client = clocked(&[20], |_, _| {
            Err(BatchError::Unsupported(Unsupported::Relay))
        });
        client.per_key_ms = 80;
        let mut lookup = Lookup::new(["a", "b"]);
        lookup
            .fetch(&client, "a", |_| false, client.deadline())
            .unwrap();
        assert_eq!(lookup.time().0, ms(100));
        lookup
            .fetch(&client, "b", |_| false, client.deadline())
            .unwrap();
        assert_eq!(lookup.time().0, ms(180));
        assert_eq!(client.calls.get(), 1);
    }

    #[test]
    fn a_read_past_the_budget_counts_and_an_expired_budget_adds_nothing() {
        let client = clocked(&[150], |queries, n| {
            Ok(queries.iter().map(|q| page(q, n, false)).collect())
        });
        let mut lookup = Lookup::new(["a"]);
        let deadline = client.start + ms(100);
        // The request ends 50 ms after the deadline and its answer is dropped.
        let late = lookup.fetch(&client, "a", |_| false, deadline);
        assert_eq!(late.unwrap_err(), "budget exhausted");
        assert_eq!(lookup.time().0, ms(150));
        // No request starts after the deadline, so no time is added.
        let expired = lookup.fetch(&client, "a", |_| false, deadline);
        assert_eq!(expired.unwrap_err(), "budget exhausted");
        assert_eq!(client.calls.get(), 1);
        assert_eq!(lookup.time().0, ms(150));
    }
}

//! A relay notification is a reason to look again, never a verdict. The relay
//! can transfer proofs and bundles, but cannot choose a process to stop.
use super::*;
use crate::outputs_relay::Client;

pub(super) fn enabled(cx: &RunCx<'_>) -> bool {
    !cx.explain && !cx.bypass && cx.hook.is_none() && cx.o.pass_env.is_empty()
}

pub(super) fn publish(outcome: &Outcome, quiet: bool) {
    let How::Recorded { proof } = &outcome.how else {
        return;
    };
    let Some(client) = Client::peer() else { return };
    match client.publish_pass(&outcome.key, proof) {
        Ok(true) if !quiet => eprintln!("stoop: shared a pass for {}", safe(&outcome.key)),
        Err(reason) => {
            // The relay appends counts when the path guard kept the proof out: how many names of
            // each rule class the proof held, and how. Counts only, never a name.
            let (head, counts) = crate::guard_diag::split_reason(&reason);
            match counts {
                Some(counts) => {
                    crate::ledger::append_guard_refusal(&counts);
                    if !quiet {
                        eprintln!(
                            "stoop: pass not shared for {}: {}; {}",
                            safe(&outcome.key),
                            safe(head),
                            counts.render()
                        );
                    }
                }
                None if !quiet => eprintln!("stoop: pass not shared: {}", safe(head)),
                None => {}
            }
        }
        _ => {}
    }
}

pub(super) fn shell_unchanged(cx: &RunCx<'_>) -> bool {
    cx.o.shell_identity.as_ref().is_none_or(|identity| {
        cx.o.argv.get(6).is_some_and(|script| {
            let path = absolutize(cx.cwd, Path::new(script));
            crate::input::identify(&path, true, false)
                .as_deref()
                .and_then(file_hash)
                == Some(identity.body_hash.as_str())
        })
    })
}

/// An explicit key is a label, not permission to reuse a different command.
/// For shell steps the runner's temporary script filename differs on each run.
pub(super) fn invocation(o: &Opts, key: &str, p: &Proof) -> bool {
    if p.command_identity != o.identity {
        return false;
    }
    if o.key.is_some() && !o.shell_key {
        return p.shell_identity.is_none()
            && p.argv.len() == o.argv.len()
            && p.argv.iter().zip(&o.argv).all(|(a, b)| OsStr::new(a) == b);
    }
    if o.shell_key {
        return p.shell_identity.as_ref().is_some_and(|identity| {
            Some(identity) == o.shell_identity.as_ref()
                && p.cwd
                    .as_deref()
                    .is_some_and(|cwd| identity.matches(key, cwd, p.scope.as_deref(), &p.argv))
        });
    }
    p.shell_identity.is_none() && shared_key_matches(key, p, &o.argv)
}

#[cfg(target_os = "linux")]
pub(super) mod race {
    use super::*;
    use crate::overlay::stop::StopGate;
    use std::os::unix::fs::MetadataExt;

    // Validated candidate pages are in signature order. All four identities
    // have fixed widths. This digest is a change notification, never a pass.
    pub(in crate::run) fn snapshot(rows: &[crate::pass::Candidate]) -> blake3::Hash {
        let mut hash = blake3::Hasher::new();
        for candidate in rows {
            hash.update(candidate.pass.signature.as_bytes());
            hash.update(candidate.pass.proof_hash.as_bytes());
            hash.update(candidate.pathset.id.as_bytes());
            hash.update(candidate.content.as_bytes());
            hash.update(&[u8::from(candidate.pass.contested_by.is_some())]);
        }
        hash.finalize()
    }

    pub(in crate::run) struct Race {
        pub(in crate::run) gate: Arc<StopGate>,
        client: Option<Client>,
        service: Option<crate::pass::Client>,
        initial: Option<blake3::Hash>,
        file_commands: crate::gha::file_commands::Snapshot,
    }

    impl Race {
        pub(in crate::run) fn arm(cx: &RunCx<'_>) -> Option<Self> {
            if !enabled(cx)
                || cx.full_reason.is_some()
                || cx.o.no_record
                || !cx.o.capture_log
                || cx.o.observer == Observer::Ptrace
                || cx.remote.is_some()
                || std::env::var_os("STOOP_DEBUG").is_some()
                || RUNTIME.with(|runtime| runtime.borrow().peer_stopped)
            {
                return None;
            }
            let client = Client::peer();
            let service = crate::pass::Client::configured();
            if client.is_none()
                && service.is_none()
                && std::env::var_os("STOOP_STORE").is_none()
                && cx.o.store.is_none()
            {
                return None;
            }
            // Neither a shared input offset nor an inherited write can be
            // rolled back if post-stop validation has to retry the command.
            crate::overlay::launch::peer_stop_inputs().ok()?;
            Some(Self {
                gate: StopGate::new(),
                client,
                service,
                initial: RUNTIME.with(|runtime| runtime.borrow_mut().hosted_snapshot.take()),
                file_commands: crate::gha::file_commands::Snapshot::capture(),
            })
        }

        /// The command thread alone owns the process. The watcher drops any
        /// restore locks before asking the launcher to stop, and is joined
        /// before the launch environment and the tee are torn down.
        pub(in crate::run) fn observe<T>(
            &self,
            cx: &RunCx<'_>,
            key: &str,
            launch: impl FnOnce() -> T,
        ) -> (T, Option<String>) {
            std::thread::scope(|scope| {
                let (done, finished) = mpsc::channel::<()>();
                let waiter = std::thread::Builder::new()
                    .name("stoop-peer".into())
                    .spawn_scoped(scope, move || self.watch(cx, key, finished));
                let result = launch();
                drop(done);
                let signature = waiter.ok().and_then(|w| w.join().ok()).flatten();
                (result, signature.filter(|_| self.gate.stopped()))
            })
        }

        fn watch(&self, cx: &RunCx<'_>, key: &str, done: mpsc::Receiver<()>) -> Option<String> {
            let path = cx.store.file(key);
            // The store publishes by atomic rename. Do not repeatedly hash a
            // workspace just to find out whether a peer has finished.
            let stamp = || {
                std::fs::symlink_metadata(&path)
                    .ok()
                    .map(|m| (m.dev(), m.ino(), m.mtime(), m.mtime_nsec()))
            };
            let mut old = None;
            let mut hosted = self.initial;
            let mut delay = Duration::from_secs(1);
            let mut more = false;
            let mut retry = false;
            while matches!(
                done.recv_timeout(delay),
                Err(mpsc::RecvTimeoutError::Timeout)
            ) {
                if !self.gate.can_stop() {
                    return None;
                }
                // Do not consume a notification while the mount is still
                // starting. An artifact already seen may not be offered again.
                if !self.gate.wait_stoppable(Duration::from_millis(100)) {
                    continue;
                }
                let ceiling = if self.service.is_some() { 5 } else { 30 };
                delay = (delay * 2).clamp(Duration::from_secs(1), Duration::from_secs(ceiling));
                let pending = std::mem::take(&mut retry);
                let arrived = !pending
                    && self.client.as_ref().is_some_and(|client| {
                        let continuation = std::mem::take(&mut more);
                        if let Ok(crate::outputs_relay::Batch::Imported { more: next }) = client
                            .find_pass(key, continuation, Instant::now() + Duration::from_secs(3))
                        {
                            more = next;
                            if more {
                                delay = Duration::ZERO;
                            }
                            true
                        } else {
                            false
                        }
                    });
                let new = stamp();
                // Candidate metadata is a notification, not a verdict. Keep
                // the last successful snapshot on errors so a later response
                // cannot consume a newly published pass without checking it.
                let rows = self.service.as_ref().and_then(|service| {
                    service
                        .watch_candidates(key, Instant::now() + Duration::from_secs(5))
                        .ok()
                });
                let changed = rows.as_deref().is_some_and(|candidates| {
                    let latest = snapshot(candidates);
                    hosted.replace(latest) != Some(latest)
                });
                if !pending && !arrived && !changed && old == new {
                    continue;
                }
                old = new;
                if done.try_recv() != Err(mpsc::TryRecvError::Empty) || !self.gate.can_stop() {
                    return None;
                }
                // Use the launch's environment snapshot, not whatever the
                // detached relay process happened to inherit. Stay silent:
                // process stdout and stderr now belong to the command's tee.
                let mut options = cx.o.clone();
                options.quiet = true;
                let check = RunCx {
                    o: &options,
                    cwd: cx.cwd,
                    root: cx.root,
                    rel_cwd: cx.rel_cwd,
                    scope: cx.scope,
                    store: cx.store,
                    hook: cx.hook,
                    full_reason: cx.full_reason,
                    max_age: cx.max_age,
                    bypass: false,
                    explain: false,
                    maintenance: cx.maintenance,
                    env_now: cx.env_now.clone(),
                    env_excluded: cx.env_excluded.clone(),
                    env_learned: cx.env_learned.clone(),
                    salt: cx.salt,
                    remote: None,
                };
                // This tick already validated every page. Give the worker
                // that one snapshot; retries and the final stop check refetch.
                RUNTIME.with(|runtime| {
                    runtime.borrow_mut().pass_preflight = rows.map(|candidates| {
                        let page = crate::pass::CandidatePage {
                            candidates,
                            next_cursor: None,
                        };
                        (key.to_owned(), Ok(page))
                    });
                });
                let Some(found) = lookup_inner(&check, key, 5, false) else {
                    retry = true;
                    continue;
                };
                if found.store_error.is_some()
                    || found.ignore_error.is_some()
                    || found.reason_code == "pass-store-unavailable"
                {
                    retry = true;
                    continue;
                }
                let Some(index) = found.hit_idx else { continue };
                let proof = &found.proofs[index];
                if !invocation(&options, key, proof)
                    || !shell_unchanged(cx)
                    || !self.file_commands.changed().is_empty()
                {
                    return None;
                }
                let signature = proof.signature(key);
                drop(found);
                if self.gate.try_stop() {
                    return Some(signature);
                }
                // An eligible gate can still be busy. Revalidate the pending
                // proof on the next attempt, even if its inode hasn't changed.
                retry = true;
                delay = Duration::from_millis(100);
            }
            None
        }
    }

    /// Never turn an interrupted execution into a new pass. Validate the
    /// winner again after teardown, including every read the loser already
    /// made. An incomplete trace or a changed signature cannot authorize a skip.
    pub(in crate::run) fn finish(
        cx: &RunCx<'_>,
        key: String,
        signature: &str,
        trace: &Trace,
        ignore: &Ignore,
        real_root: &Path,
    ) -> Outcome {
        RUNTIME.with(|runtime| {
            let mut runtime = runtime.borrow_mut();
            runtime.peer_stopped = true;
            runtime.pass_preflight_started = None;
            runtime.pass_preflight = None;
            runtime.matched_signature = None;
        });
        if !trace.unsound.is_empty() || !trace.written.is_empty() || !trace.created_dirs.is_empty()
        {
            eprintln!("stoop: cannot confirm a clean peer stop for {}", safe(&key));
            return Outcome {
                status: 1,
                key,
                how: How::Failed,
                report: Report::default(),
                measure: Measure::None,
            };
        }
        let checked = lookup_inner(cx, &key, lookup_seconds(), false);
        let Some(mut lookup) =
            checked.filter(|l| l.store_error.is_none() && l.ignore_error.is_none())
        else {
            return Outcome {
                status: plain(&cx.o.argv, &[]),
                key,
                how: How::Untraced,
                report: Report::default(),
                measure: Measure::None,
            };
        };
        if let Some(index) = lookup.hit_idx {
            let proof = &lookup.proofs[index];
            let matches = proof.signature(&key) == signature
                && invocation(cx.o, &key, proof)
                && shell_unchanged(cx)
                && assemble(cx.root, real_root, trace, ignore).is_ok_and(|observed| {
                    observed.outputs.is_empty()
                        && observed.removed.is_empty()
                        && observed.inputs.iter().all(|read| {
                            proof
                                .inputs
                                .binary_search_by(|input| input.path.cmp(&read.path))
                                .is_ok_and(|i| proof.inputs[i].id == read.id)
                        })
                });
            if !matches {
                lookup.hit_idx = None;
                lookup.restore = None;
                lookup.log = None;
                lookup.why = "inputs changed during peer handoff".into();
                lookup.reason_code = "input";
            }
        }
        // A failed restore follows the normal run path. `peer_stopped` keeps
        // that clean retry from being interrupted a second time.
        let outcome = legacy_finish(cx, key, &mut lookup);
        if matches!(outcome.how, How::Skipped { .. }) {
            set_exit_kind(trace::ExitKind::Exited);
            RUNTIME.with(|runtime| {
                let mut runtime = runtime.borrow_mut();
                runtime.report.reason = "matching peer passed".into();
                runtime.report.reason_code = "peer";
            });
            if !cx.o.quiet {
                eprintln!("stoop: exited early: a peer passed {}", safe(&outcome.key));
            }
        }
        outcome
    }
}

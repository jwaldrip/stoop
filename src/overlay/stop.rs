//! Scoped Linux command stop gate for peer-won runs.
//!
//! A watcher thread polls `can_stop()` and calls `try_stop()` on the active run's gate. The gate
//! admits host mutations and output forwarding only while open; once a stop is committed, no
//! further host mutation executes and held output is forwarded only if the command exited on its
//! own before the stop took effect.

use std::cell::RefCell;
use std::ffi::OsStr;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::log::Stream;

/// Maximum time `try_stop()` holds new mutations and output while draining in-flight operations.
const STOP_HOLD_BUDGET: Duration = Duration::from_millis(250);

thread_local! {
    static CURRENT: RefCell<Option<Arc<StopGate>>> = const { RefCell::new(None) };
}

/// Returns the gate installed on the current thread, if any.
pub(crate) fn current() -> Option<Arc<StopGate>> {
    CURRENT.with(|slot| slot.borrow().clone())
}

/// Restores the thread's previous [`StopGate`] slot when dropped.
#[must_use = "dropping the guard immediately restores the previous StopGate"]
pub(crate) struct InstallGuard {
    previous: Option<Arc<StopGate>>,
}

impl Drop for InstallGuard {
    fn drop(&mut self) {
        let previous = self.previous.take();
        CURRENT.with(|slot| {
            *slot.borrow_mut() = previous;
        });
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Open,
    Holding,
    Committed,
    Killed,
    Closed,
}

#[derive(Debug)]
struct ProbeState {
    first: Vec<u8>,
    second: Vec<u8>,
    node: Option<u64>,
    created: bool,
}

impl ProbeState {
    fn new(nonce: &str) -> Self {
        let first = format!(".stoop-write-probe-{nonce}").into_bytes();
        let mut second = first.clone();
        second.extend_from_slice(b"-r");
        Self {
            first,
            second,
            node: None,
            created: false,
        }
    }

    fn matches_create(&self, name: &OsStr) -> bool {
        name.as_bytes() == self.first.as_slice()
    }

    fn matches_remove(&self, name: &OsStr) -> bool {
        let bytes = name.as_bytes();
        bytes == self.first.as_slice() || bytes == self.second.as_slice()
    }

    fn matches_rename(&self, from: &OsStr, to: &OsStr) -> bool {
        from.as_bytes() == self.first.as_slice() && to.as_bytes() == self.second.as_slice()
    }
}

struct State {
    phase: Phase,
    dirty: bool,
    output_seen: bool,
    forwarded: [u64; 2],
    inflight_mut: u32,
    inflight_out: u32,
    ever_started: bool,
    exited: bool,
    stopped_ack: bool,
    ineligible: bool,
    peer_stopped: bool,
    stopper: Option<UnixStream>,
    probe: Option<ProbeState>,
}

/// Coordinates a scoped early stop across `UnixHost`, `Tee`, `launch_linux`, and a watcher.
pub(crate) struct StopGate {
    inner: Mutex<State>,
    cvar: Condvar,
}

pub(crate) struct MutationPermit<'a> {
    gate: &'a StopGate,
    is_probe: bool,
}

impl MutationPermit<'_> {
    pub(crate) fn is_probe(&self) -> bool {
        self.is_probe
    }

    pub(crate) fn note_probe_created(&self) {
        if !self.is_probe {
            return;
        }
        let mut guard = self.gate.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(probe) = &mut guard.probe {
            probe.created = true;
        }
    }

    pub(crate) fn set_probe_node(&self, node: u64) {
        if !self.is_probe {
            return;
        }
        let mut guard = self.gate.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(probe) = &mut guard.probe {
            probe.node = Some(node);
        }
    }

    pub(crate) fn note_probe_removed(&self) {
        if !self.is_probe {
            return;
        }
        let mut guard = self.gate.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(probe) = &mut guard.probe {
            probe.created = false;
            probe.node = None;
        }
    }
}

impl Drop for MutationPermit<'_> {
    fn drop(&mut self) {
        let mut guard = self.gate.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.inflight_mut = guard.inflight_mut.saturating_sub(1);
        if guard.inflight_mut == 0 {
            self.gate.cvar.notify_all();
        }
    }
}

pub(crate) struct OutputPermit<'a> {
    gate: &'a StopGate,
    stream: Stream,
    len: u64,
    broken: bool,
}

impl OutputPermit<'_> {
    pub(crate) fn mark_broken(&mut self) {
        self.broken = true;
    }
}

impl Drop for OutputPermit<'_> {
    fn drop(&mut self) {
        let mut guard = self.gate.inner.lock().unwrap_or_else(|e| e.into_inner());
        if self.broken {
            guard.ineligible = true;
        } else {
            let idx = usize::from(self.stream == Stream::Err);
            guard.forwarded[idx] = guard.forwarded[idx].saturating_add(self.len);
        }
        guard.inflight_out = guard.inflight_out.saturating_sub(1);
        self.gate.cvar.notify_all();
    }
}

pub(crate) enum OutputDecision<'a> {
    Forward(OutputPermit<'a>),
    Discard,
}

fn send_stop_byte(stream: &UnixStream) -> io::Result<()> {
    let byte = b"K";
    loop {
        let rc = unsafe {
            libc::send(
                stream.as_raw_fd(),
                byte.as_ptr().cast(),
                1,
                libc::MSG_NOSIGNAL,
            )
        };
        if rc == 1 {
            return Ok(());
        }
        if rc == 0 {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

impl StopGate {
    /// Creates an open gate for a single command invocation.
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(State {
                phase: Phase::Open,
                dirty: false,
                output_seen: false,
                forwarded: [0, 0],
                inflight_mut: 0,
                inflight_out: 0,
                ever_started: false,
                exited: false,
                stopped_ack: false,
                ineligible: false,
                peer_stopped: false,
                stopper: None,
                probe: None,
            }),
            cvar: Condvar::new(),
        })
    }

    /// Installs this gate in thread-local storage until the returned guard is dropped.
    pub(crate) fn install(self: &Arc<Self>) -> InstallGuard {
        let previous = CURRENT.with(|slot| slot.borrow_mut().replace(Arc::clone(self)));
        InstallGuard { previous }
    }

    /// Returns true while the run can still become (or is currently) stoppable.
    ///
    /// Returns false permanently once any real host mutation, output byte, natural exit, broken
    /// stream, or completed stop occurs. Returns true before the launcher reports ready so a
    /// scoped watcher can retry until `try_stop()` succeeds or eligibility ends.
    pub(crate) fn can_stop(&self) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.phase == Phase::Open
            && !guard.dirty
            && !guard.output_seen
            && guard.forwarded == [0, 0]
            && !guard.exited
            && !guard.ineligible
            && !guard.peer_stopped
    }

    /// Attempts to hold new mutations/output, confirm clean state, and signal the owned helper.
    ///
    /// Returns true only after `K` has been written to the launcher's control socket and the gate
    /// is committed. Returns false on any refusal or before the launcher is ready.
    pub(crate) fn try_stop(&self) -> bool {
        self.try_stop_within(STOP_HOLD_BUDGET)
    }

    fn try_stop_within(&self, budget: Duration) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.phase != Phase::Open
            || guard.dirty
            || guard.output_seen
            || guard.forwarded != [0, 0]
            || guard.exited
            || guard.ineligible
            || guard.peer_stopped
            || guard.stopper.is_none()
        {
            return false;
        }
        guard.phase = Phase::Holding;
        let deadline = Instant::now() + budget;
        while (guard.inflight_mut > 0 || guard.inflight_out > 0)
            && guard.phase == Phase::Holding
            && !guard.dirty
            && !guard.output_seen
            && guard.forwarded == [0, 0]
            && !guard.exited
            && !guard.ineligible
        {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let (next, timeout) = self
                .cvar
                .wait_timeout(guard, remaining)
                .unwrap_or_else(|e| e.into_inner());
            guard = next;
            if timeout.timed_out() {
                break;
            }
        }
        if guard.phase != Phase::Holding
            || guard.inflight_mut > 0
            || guard.inflight_out > 0
            || guard.dirty
            || guard.output_seen
            || guard.forwarded != [0, 0]
            || guard.exited
            || guard.ineligible
            || guard.stopper.is_none()
        {
            if guard.phase == Phase::Holding {
                guard.phase = Phase::Open;
                self.cvar.notify_all();
            }
            return false;
        }
        let stopper = guard.stopper.take().expect("checked stopper present");
        if send_stop_byte(&stopper).is_err() {
            guard.ineligible = true;
            guard.phase = Phase::Open;
            self.cvar.notify_all();
            return false;
        }
        guard.phase = Phase::Committed;
        self.cvar.notify_all();
        true
    }

    /// Returns true ONLY after a confirmed peer stop and clean teardown with no natural status.
    pub(crate) fn stopped(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .peer_stopped
    }

    fn admit_with(&self, matches_probe: impl Fn(&State) -> bool) -> io::Result<MutationPermit<'_>> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            match guard.phase {
                Phase::Open => {
                    let is_probe = matches_probe(&guard);
                    if !is_probe {
                        guard.dirty = true;
                    }
                    guard.inflight_mut = guard
                        .inflight_mut
                        .checked_add(1)
                        .expect("inflight_mut overflow");
                    return Ok(MutationPermit {
                        gate: self,
                        is_probe,
                    });
                }
                Phase::Holding | Phase::Committed => {
                    guard = self.cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
                }
                Phase::Killed | Phase::Closed => {
                    return Err(io::Error::from_raw_os_error(libc::EIO));
                }
            }
        }
    }

    pub(crate) fn admit_mutation(&self) -> io::Result<MutationPermit<'_>> {
        self.admit_with(|_| false)
    }

    pub(crate) fn admit_create(
        &self,
        is_root_0: bool,
        exclusive: bool,
        is_file: bool,
        name: &OsStr,
    ) -> io::Result<MutationPermit<'_>> {
        self.admit_with(|state| {
            is_root_0
                && exclusive
                && is_file
                && !state.ever_started
                && state
                    .probe
                    .as_ref()
                    .is_some_and(|probe| probe.matches_create(name))
        })
    }

    pub(crate) fn admit_node_mutation(&self, node: u64) -> io::Result<MutationPermit<'_>> {
        self.admit_with(|state| {
            !state.ever_started
                && state
                    .probe
                    .as_ref()
                    .is_some_and(|probe| probe.node == Some(node))
        })
    }

    pub(crate) fn admit_rename(
        &self,
        from_root_0: bool,
        to_root_0: bool,
        flags: u32,
        from: &OsStr,
        to: &OsStr,
    ) -> io::Result<MutationPermit<'_>> {
        self.admit_with(|state| {
            from_root_0
                && to_root_0
                && flags == 0
                && !state.ever_started
                && state
                    .probe
                    .as_ref()
                    .is_some_and(|probe| probe.matches_rename(from, to))
        })
    }

    pub(crate) fn admit_remove(
        &self,
        is_root_0: bool,
        rmdir: bool,
        name: &OsStr,
    ) -> io::Result<MutationPermit<'_>> {
        self.admit_with(|state| {
            is_root_0
                && !rmdir
                && !state.ever_started
                && state
                    .probe
                    .as_ref()
                    .is_some_and(|probe| probe.matches_remove(name))
        })
    }

    pub(crate) fn output(&self, stream: Stream, len: usize) -> OutputDecision<'_> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            match guard.phase {
                Phase::Holding | Phase::Committed | Phase::Killed => {
                    guard = self.cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
                }
                Phase::Closed if guard.peer_stopped => return OutputDecision::Discard,
                Phase::Open | Phase::Closed => {
                    guard.output_seen = true;
                    guard.inflight_out = guard
                        .inflight_out
                        .checked_add(1)
                        .expect("inflight_out overflow");
                    return OutputDecision::Forward(OutputPermit {
                        gate: self,
                        stream,
                        len: len as u64,
                        broken: false,
                    });
                }
            }
        }
    }

    pub(crate) fn mark_output_broken(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.ineligible = true;
        self.cvar.notify_all();
    }

    pub(crate) fn begin_attempt(&self, probe_nonce: Option<String>) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.ever_started || guard.phase != Phase::Open {
            guard.ineligible = true;
            guard.stopper = None;
            guard.probe = None;
            return;
        }
        guard.stopper = None;
        guard.stopped_ack = false;
        guard.probe = probe_nonce.as_deref().map(ProbeState::new);
    }

    pub(crate) fn mark_started(&self, stopper: UnixStream) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(probe) = guard.probe.take() {
            if probe.created {
                guard.dirty = true;
            }
        }
        guard.ever_started = true;
        if guard.phase == Phase::Open && !guard.exited && !guard.ineligible {
            guard.stopper = Some(stopper);
        }
        self.cvar.notify_all();
    }

    pub(crate) fn mark_ineligible(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.ineligible = true;
        guard.stopper = None;
        if guard.phase == Phase::Holding {
            guard.phase = Phase::Open;
        }
        self.cvar.notify_all();
    }

    pub(crate) fn mark_exited(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(probe) = guard.probe.take() {
            if probe.created {
                guard.dirty = true;
            }
        }
        guard.exited = true;
        guard.stopper = None;
        match guard.phase {
            Phase::Holding => {
                guard.phase = Phase::Open;
            }
            Phase::Committed => {
                guard.phase = Phase::Closed;
            }
            Phase::Open | Phase::Killed | Phase::Closed => {}
        }
        self.cvar.notify_all();
    }

    pub(crate) fn mark_stopped(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.stopped_ack = true;
        guard.stopper = None;
        if guard.phase == Phase::Committed {
            guard.phase = Phase::Killed;
        }
        self.cvar.notify_all();
    }

    pub(crate) fn mark_finished(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.stopper = None;
        if let Some(probe) = guard.probe.take() {
            if probe.created {
                guard.dirty = true;
            }
        }
        match guard.phase {
            Phase::Holding => {
                guard.exited = true;
                guard.phase = Phase::Open;
            }
            Phase::Committed if !guard.stopped_ack => {
                guard.ineligible = true;
                guard.phase = Phase::Closed;
            }
            _ => {}
        }
        self.cvar.notify_all();
    }

    pub(crate) fn abort_on_error(&self, started: bool) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.stopper = None;
        if let Some(probe) = guard.probe.take() {
            if probe.created {
                guard.dirty = true;
            }
        }
        if started || guard.ever_started || guard.phase != Phase::Open {
            guard.ineligible = true;
            guard.phase = Phase::Closed;
        }
        self.cvar.notify_all();
    }

    pub(crate) fn finish_attempt(
        &self,
        saw_status_line: bool,
        failed: bool,
        confirmed: bool,
    ) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.stopper = None;
        if let Some(probe) = guard.probe.take() {
            if probe.created {
                guard.dirty = true;
            }
        }
        if saw_status_line {
            guard.exited = true;
        }
        let peer_stopped = guard.phase == Phase::Killed
            && guard.stopped_ack
            && !saw_status_line
            && !guard.exited
            && !failed
            && confirmed
            && !guard.dirty
            && !guard.output_seen
            && guard.forwarded == [0, 0]
            && !guard.ineligible;
        if peer_stopped {
            guard.peer_stopped = true;
            guard.phase = Phase::Closed;
        } else if guard.ever_started
            || saw_status_line
            || guard.exited
            || guard.ineligible
            || !confirmed
            || guard.phase != Phase::Open
        {
            guard.exited = true;
            guard.phase = Phase::Closed;
        }
        self.cvar.notify_all();
        peer_stopped
    }

    pub(crate) fn abort_attempt(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.stopper = None;
        if let Some(probe) = guard.probe.take() {
            if probe.created {
                guard.dirty = true;
            }
        }
        if guard.ever_started || guard.phase != Phase::Open {
            guard.ineligible = true;
            guard.phase = Phase::Closed;
        }
        self.cvar.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::sync::mpsc;
    use std::sync::Barrier;

    #[test]
    fn install_restores_previous_gate_on_drop() {
        assert!(current().is_none());
        let outer = StopGate::new();
        let inner = StopGate::new();
        {
            let _outer_guard = outer.install();
            assert!(Arc::ptr_eq(&current().unwrap(), &outer));
            {
                let _inner_guard = inner.install();
                assert!(Arc::ptr_eq(&current().unwrap(), &inner));
            }
            assert!(Arc::ptr_eq(&current().unwrap(), &outer));
        }
        assert!(current().is_none());
    }

    #[test]
    fn can_stop_allows_retry_until_ready_and_refuses_permanently_on_dirty_output_or_exit() {
        let gate = StopGate::new();
        assert!(gate.can_stop());
        assert!(!gate.try_stop());
        assert!(gate.can_stop());

        let dirty = StopGate::new();
        let permit = dirty.admit_mutation().unwrap();
        assert!(!dirty.can_stop());
        drop(permit);
        assert!(!dirty.can_stop());
        assert!(!dirty.try_stop());
        dirty.begin_attempt(None);
        assert!(!dirty.can_stop());

        let with_output = StopGate::new();
        match with_output.output(Stream::Out, 5) {
            OutputDecision::Forward(permit) => drop(permit),
            OutputDecision::Discard => panic!("open gate discarded output"),
        }
        assert!(!with_output.can_stop());
        assert!(!with_output.try_stop());

        let exited = StopGate::new();
        let (_helper_end, parent_end) = UnixStream::pair().unwrap();
        exited.begin_attempt(None);
        exited.mark_started(parent_end);
        exited.mark_exited();
        assert!(!exited.can_stop());
        assert!(!exited.try_stop());
        assert!(!exited.stopped());
    }

    #[test]
    fn owned_control_socket_stop_writes_k_gates_mutations_and_confirms_only_on_clean_teardown() {
        let gate = StopGate::new();
        let (mut helper_end, parent_end) = UnixStream::pair().unwrap();
        gate.begin_attempt(None);
        gate.mark_started(parent_end);

        assert!(gate.can_stop());
        assert!(gate.try_stop());
        assert!(!gate.can_stop());
        assert!(!gate.try_stop());
        assert!(!gate.stopped());

        let mut byte = [0u8; 1];
        helper_end.read_exact(&mut byte).unwrap();
        assert_eq!(&byte, b"K");

        let (tx, rx) = mpsc::channel();
        let gate_thread = Arc::clone(&gate);
        let waiter = std::thread::spawn(move || {
            let err = gate_thread
                .admit_mutation()
                .err()
                .expect("post-commit mutation must fail");
            tx.send(err.raw_os_error()).unwrap();
        });
        assert!(rx.recv_timeout(Duration::from_millis(80)).is_err());

        gate.mark_stopped();
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            Some(libc::EIO)
        );
        waiter.join().unwrap();

        assert!(!gate.stopped());
        assert!(gate.finish_attempt(false, false, true));
        assert!(gate.stopped());
    }

    #[test]
    fn natural_status_or_unconfirmed_teardown_prevents_stopped_after_commit() {
        let natural = StopGate::new();
        let (_helper_end, parent_end) = UnixStream::pair().unwrap();
        natural.begin_attempt(None);
        natural.mark_started(parent_end);
        assert!(natural.try_stop());
        natural.mark_exited();
        natural.mark_stopped();
        assert!(!natural.finish_attempt(true, false, true));
        assert!(!natural.stopped());

        let unconfirmed = StopGate::new();
        let (_helper_end, parent_end) = UnixStream::pair().unwrap();
        unconfirmed.begin_attempt(None);
        unconfirmed.mark_started(parent_end);
        assert!(unconfirmed.try_stop());
        unconfirmed.mark_stopped();
        assert!(!unconfirmed.finish_attempt(false, false, false));
        assert!(!unconfirmed.stopped());

        let no_ack = StopGate::new();
        let (_helper_end, parent_end) = UnixStream::pair().unwrap();
        no_ack.begin_attempt(None);
        no_ack.mark_started(parent_end);
        assert!(no_ack.try_stop());
        assert!(!no_ack.finish_attempt(false, false, true));
        assert!(!no_ack.stopped());
    }

    #[test]
    fn holding_drain_blocks_mutations_and_reverts_when_budget_expires_or_exits() {
        // 1. Busy drain budget expiry reverts Holding -> Open without losing eligibility.
        let busy = StopGate::new();
        let (_helper_end, parent_end) = UnixStream::pair().unwrap();
        busy.begin_attempt(Some("abcd".into()));
        let probe_permit = busy
            .admit_create(true, true, true, OsStr::new(".stoop-write-probe-abcd"))
            .unwrap();
        {
            busy.inner.lock().unwrap().stopper = Some(parent_end);
        }
        assert!(!busy.try_stop_within(Duration::from_millis(15)));
        assert!(busy.can_stop());
        drop(probe_permit);
        assert!(busy.try_stop());

        // 2. Concurrent mutation stays blocked during Holding until released.
        let gate = StopGate::new();
        let (_helper_end, parent_end) = UnixStream::pair().unwrap();
        gate.begin_attempt(Some("1234".into()));
        let probe_permit = gate
            .admit_create(true, true, true, OsStr::new(".stoop-write-probe-1234"))
            .unwrap();
        {
            gate.inner.lock().unwrap().stopper = Some(parent_end);
        }
        let barrier = Arc::new(Barrier::new(2));
        let stop_gate = Arc::clone(&gate);
        let stop_barrier = Arc::clone(&barrier);
        let stopper_thread = std::thread::spawn(move || {
            stop_barrier.wait();
            stop_gate.try_stop_within(Duration::from_secs(5))
        });
        barrier.wait();
        while gate.inner.lock().unwrap().phase != Phase::Holding {
            std::thread::yield_now();
        }
        let (tx, rx) = mpsc::channel();
        let mutator_gate = Arc::clone(&gate);
        let mutator = std::thread::spawn(move || {
            let permit = mutator_gate.admit_mutation().unwrap();
            tx.send(()).unwrap();
            drop(permit);
        });
        assert!(rx.recv_timeout(Duration::from_millis(40)).is_err());
        gate.mark_exited();
        assert!(!stopper_thread.join().unwrap());
        drop(probe_permit);
        rx.recv_timeout(Duration::from_secs(2)).unwrap();
        mutator.join().unwrap();
        assert!(!gate.can_stop());
    }

    #[test]
    fn userns_probe_only_exempt_before_started_and_for_exact_nonce() {
        let gate = StopGate::new();
        let (_helper_end, parent_end) = UnixStream::pair().unwrap();
        gate.begin_attempt(Some("feedface".into()));

        let create = gate
            .admit_create(true, true, true, OsStr::new(".stoop-write-probe-feedface"))
            .unwrap();
        assert!(create.is_probe());
        create.note_probe_created();
        create.set_probe_node(42);
        drop(create);
        assert!(gate.can_stop());

        let write = gate.admit_node_mutation(42).unwrap();
        assert!(write.is_probe());
        drop(write);
        assert!(gate.can_stop());

        let rename = gate
            .admit_rename(
                true,
                true,
                0,
                OsStr::new(".stoop-write-probe-feedface"),
                OsStr::new(".stoop-write-probe-feedface-r"),
            )
            .unwrap();
        assert!(rename.is_probe());
        drop(rename);
        assert!(gate.can_stop());

        let remove = gate
            .admit_remove(true, false, OsStr::new(".stoop-write-probe-feedface-r"))
            .unwrap();
        assert!(remove.is_probe());
        remove.note_probe_removed();
        drop(remove);
        assert!(gate.can_stop());

        gate.mark_started(parent_end);
        assert!(gate.can_stop());

        let post_start = gate
            .admit_create(true, true, true, OsStr::new(".stoop-write-probe-feedface"))
            .unwrap();
        assert!(!post_start.is_probe());
        drop(post_start);
        assert!(!gate.can_stop());
    }
}

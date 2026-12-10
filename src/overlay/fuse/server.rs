use super::{
    dispatch,
    state::State,
    wire::{self, Request, MAX_REQUEST},
    FuseServer,
};
use crate::overlay::{Bind, Endpoint, Host, Running, Server};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const WORKERS: usize = 4;
const QUEUE: usize = 64;

#[derive(Default)]
struct Requests {
    stopping: bool,
    in_flight: usize,
    reply_error: Option<String>,
}

type RequestGate = Arc<(Mutex<Requests>, Condvar)>;

struct TransportExit(RequestGate);

impl Drop for TransportExit {
    fn drop(&mut self) {
        let (lock, _) = &*self.0;
        let mut requests = lock.lock().unwrap_or_else(|e| e.into_inner());
        if !requests.stopping {
            requests
                .reply_error
                .get_or_insert_with(|| "FUSE transport exited unexpectedly".to_string());
        }
    }
}

struct InFlight(RequestGate);

impl Drop for InFlight {
    fn drop(&mut self) {
        let (lock, changed) = &*self.0;
        let mut requests = lock.lock().unwrap_or_else(|e| e.into_inner());
        requests.in_flight -= 1;
        changed.notify_all();
    }
}

struct Active {
    endpoint: Endpoint,
    stop: Arc<AtomicBool>,
    requests: RequestGate,
    threads: Vec<JoinHandle<()>>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl Running for Active {
    fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// A WouldBlock result means a worker has not stopped; the caller must veto recording.
    fn shutdown(&mut self) -> io::Result<()> {
        let (lock, _) = &*self.requests;
        lock.lock().unwrap_or_else(|e| e.into_inner()).stopping = true;
        self.stop.store(true, Ordering::Release);
        for thread in self.threads.drain(..) {
            if thread.join().is_err() {
                lock.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .reply_error
                    .get_or_insert_with(|| "FUSE transport thread panicked".to_string());
            }
        }
        let deadline = Instant::now() + Duration::from_millis(100);
        loop {
            let finished = self
                .workers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .all(JoinHandle::is_finished);
            if finished {
                break;
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "FUSE workers have not stopped",
                ));
            }
            thread::sleep(Duration::from_millis(1));
        }
        let mut workers = self.workers.lock().unwrap_or_else(|e| e.into_inner());
        for worker in workers.drain(..) {
            if worker.join().is_err() {
                lock.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .reply_error
                    .get_or_insert_with(|| "FUSE worker thread panicked".to_string());
            }
        }
        let requests = lock.lock().unwrap_or_else(|e| e.into_inner());
        match &requests.reply_error {
            Some(error) => Err(io::Error::other(error.clone())),
            None => Ok(()),
        }
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

fn duplicate(fd: RawFd) -> io::Result<OwnedFd> {
    let duplicated = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duplicated < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(duplicated) };
    let flags = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(owned)
}

impl Server for FuseServer {
    fn start(host: Arc<dyn Host>, bind: Bind) -> io::Result<Box<dyn Running>> {
        let Bind::Fuse { devices } = &bind else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "FUSE requires device descriptors",
            ));
        };
        if devices.is_empty() || devices.len() != host.export_count() as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "FUSE requires one descriptor per export",
            ));
        }
        let fds = devices
            .iter()
            .copied()
            .map(duplicate)
            .collect::<io::Result<Vec<_>>>()?;
        let stop = Arc::new(AtomicBool::new(false));
        let mut active = Active {
            endpoint: Endpoint {
                bind,
                port: None,
                secret: String::new(),
            },
            stop: Arc::clone(&stop),
            requests: Arc::new((Mutex::new(Requests::default()), Condvar::new())),
            threads: Vec::new(),
            workers: Arc::new(Mutex::new(Vec::new())),
        };
        for (export, fd) in fds.into_iter().enumerate() {
            let requests = Arc::clone(&active.requests);
            let state = Arc::new(State::new(Arc::clone(&host), export as u32));
            let stopped = Arc::clone(&stop);
            let workers = Arc::clone(&active.workers);
            let (ready_tx, ready_rx) = mpsc::sync_channel(1);
            let thread = thread::Builder::new()
                .name(format!("stoop-fuse-{export}"))
                .spawn(move || serve(fd, state, stopped, requests, workers, ready_tx))?;
            active.threads.push(thread);
            ready_rx
                .recv()
                .map_err(|_| io::Error::other("FUSE worker setup failed"))??;
        }
        Ok(Box::new(active))
    }
}

pub(super) fn process(state: &State, bytes: &[u8]) -> Option<Vec<u8>> {
    let opcode = wire::get_u32(bytes, 4).ok()?;
    let unique = wire::get_u64(bytes, 8).ok()?;
    if unique == 0 || opcode == 2 || opcode == 42 {
        return None;
    }
    let request = match Request::parse(bytes) {
        Ok(request) => request,
        Err(_) => return Some(wire::response(unique, -libc::EINVAL, &[])),
    };
    let (error, body) = match dispatch::dispatch(state, &request) {
        Ok(body) => (0, body),
        Err(error) => (-error.raw_os_error().unwrap_or(libc::EIO), Vec::new()),
    };
    Some(wire::response(request.unique, error, &body))
}

fn write_response(fd: RawFd, bytes: &[u8], stop: &AtomicBool) -> io::Result<()> {
    write_response_with(fd, bytes, stop, |fd, bytes| {
        let count = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if count < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(count as usize)
        }
    })
}

pub(super) fn write_response_with(
    fd: RawFd,
    bytes: &[u8],
    stop: &AtomicBool,
    mut write: impl FnMut(RawFd, &[u8]) -> io::Result<usize>,
) -> io::Result<()> {
    while !stop.load(Ordering::Acquire) {
        match write(fd, bytes) {
            Ok(count) if count == bytes.len() => return Ok(()),
            Ok(_) => return Err(io::Error::new(io::ErrorKind::WriteZero, "short FUSE reply")),
            Err(error) => match error.raw_os_error() {
                Some(libc::ENOENT) => return Ok(()),
                Some(libc::EINTR) => continue,
                Some(libc::EAGAIN) => {
                    let mut pollfd = libc::pollfd {
                        fd,
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    unsafe {
                        libc::poll(&mut pollfd, 1, 20);
                    }
                }
                _ => return Err(error),
            },
        }
    }
    Ok(())
}

fn connection_gone(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::ENODEV) | Some(libc::EBADF) | Some(libc::EPIPE) | Some(libc::ENOTCONN)
    )
}

fn serve(
    fd: OwnedFd,
    state: Arc<State>,
    stop: Arc<AtomicBool>,
    gate: RequestGate,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
    ready: mpsc::SyncSender<io::Result<()>>,
) {
    let wake_pair = UnixDatagram::pair().and_then(|(read, write)| {
        read.set_nonblocking(true)?;
        write.set_nonblocking(true)?;
        Ok((read, Arc::new(write)))
    });
    let (wake_read, wake_write) = match wake_pair {
        Ok(pair) => pair,
        Err(error) => {
            let _ = ready.send(Err(error));
            return;
        }
    };
    let _transport_exit = TransportExit(Arc::clone(&gate));
    let (requests_tx, requests_rx) = mpsc::sync_channel::<Vec<u8>>(QUEUE);
    let requests_rx = Arc::new(Mutex::new(requests_rx));
    let (replies_tx, replies_rx) = mpsc::sync_channel::<Vec<u8>>(QUEUE);
    for index in 0..WORKERS {
        let requests = Arc::clone(&requests_rx);
        let replies = replies_tx.clone();
        let wake = Arc::clone(&wake_write);
        let state = Arc::clone(&state);
        let gate = Arc::clone(&gate);
        let spawn = thread::Builder::new()
            .name(format!("stoop-fuse-worker-{index}"))
            .spawn(move || loop {
                let request = requests.lock().unwrap_or_else(|e| e.into_inner()).recv();
                let Ok(request) = request else {
                    break;
                };
                let _ = wake.send(&[1]);
                let flight = {
                    let mut requests = gate.0.lock().unwrap_or_else(|e| e.into_inner());
                    if requests.stopping {
                        break;
                    }
                    requests.in_flight += 1;
                    InFlight(Arc::clone(&gate))
                };
                let reply = process(&state, &request);
                drop(flight);
                if let Some(reply) = reply {
                    if replies.send(reply).is_err() {
                        break;
                    }
                    let _ = wake.send(&[1]);
                }
            });
        match spawn {
            Ok(worker) => workers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(worker),
            Err(error) => {
                let _ = ready.send(Err(error));
                return;
            }
        }
    }
    let _ = ready.send(Ok(()));
    drop(replies_tx);
    let raw = fd.as_raw_fd();
    let mut seen_request = false;
    let mut pending = None;
    let mut buffer = vec![0u8; MAX_REQUEST];
    // Probe only: answer each request on this thread, with no handoff to a worker.
    let inline = cfg!(feature = "fault-injection")
        && std::env::var_os("STOOP_FUSE_INLINE").is_some_and(|v| v == "1");
    if std::env::var_os("STOOP_DEBUG").is_some() {
        eprintln!("stoop: fuse inline={inline}");
    }
    while !stop.load(Ordering::Acquire) {
        while let Ok(reply) = replies_rx.try_recv() {
            if let Err(error) = write_response(raw, &reply, &stop) {
                let terminal = connection_gone(&error);
                let mut requests = gate.0.lock().unwrap_or_else(|e| e.into_inner());
                requests
                    .reply_error
                    .get_or_insert_with(|| format!("FUSE reply failed: {error}"));
                if terminal {
                    return;
                }
            }
        }
        if let Some(request) = pending.take() {
            match requests_tx.try_send(request) {
                Ok(()) => {}
                Err(mpsc::TrySendError::Full(request)) => pending = Some(request),
                Err(mpsc::TrySendError::Disconnected(_)) => break,
            }
        }
        let mut pollfds = [
            libc::pollfd {
                fd: raw,
                events: if pending.is_none() { libc::POLLIN } else { 0 },
                revents: 0,
            },
            libc::pollfd {
                fd: wake_read.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let count = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, 20) };
        if count < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        if count == 0 {
            continue;
        }
        if pollfds[1].revents & libc::POLLIN != 0 {
            let mut wake = [0u8; 64];
            while wake_read.recv(&mut wake).is_ok() {}
        }
        let events = pollfds[0].revents;
        if events & (libc::POLLHUP | libc::POLLNVAL) != 0 {
            break;
        }
        if events & libc::POLLERR != 0 {
            if seen_request {
                break;
            }
            // A freshly opened /dev/fuse is not connected until its mount is installed.
            thread::sleep(Duration::from_millis(20));
            continue;
        }
        if events & libc::POLLIN == 0 || pending.is_some() {
            continue;
        }
        let count = unsafe { libc::read(raw, buffer.as_mut_ptr().cast(), buffer.len()) };
        if count < 0 {
            let error = io::Error::last_os_error();
            if matches!(error.raw_os_error(), Some(libc::EINTR) | Some(libc::EAGAIN)) {
                continue;
            }
            if !seen_request && error.raw_os_error() == Some(libc::ENODEV) {
                thread::sleep(Duration::from_millis(20));
                continue;
            }
            break;
        }
        if count == 0 {
            break;
        }
        seen_request = true;
        if inline {
            let flight = {
                let mut requests = gate.0.lock().unwrap_or_else(|e| e.into_inner());
                if requests.stopping {
                    break;
                }
                requests.in_flight += 1;
                InFlight(Arc::clone(&gate))
            };
            let reply = process(&state, &buffer[..count as usize]);
            drop(flight);
            if let Some(reply) = reply {
                if let Err(error) = write_response(raw, &reply, &stop) {
                    let terminal = connection_gone(&error);
                    let mut requests = gate.0.lock().unwrap_or_else(|e| e.into_inner());
                    requests
                        .reply_error
                        .get_or_insert_with(|| format!("FUSE reply failed: {error}"));
                    if terminal {
                        return;
                    }
                }
            }
            continue;
        }
        pending = Some(buffer[..count as usize].to_vec());
    }
}

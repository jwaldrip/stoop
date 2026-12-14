use super::{
    dispatch,
    state::State,
    wire::{self, Request, MAX_REQUEST},
    FuseServer,
};
use crate::overlay::{Bind, Endpoint, Host, Running, Server};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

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
    wake: Option<UnixStream>,
    requests: RequestGate,
    threads: Vec<JoinHandle<()>>,
}

impl Running for Active {
    fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// A WouldBlock result means a transport has not stopped; the caller must veto recording.
    fn shutdown(&mut self) -> io::Result<()> {
        let (lock, _) = &*self.requests;
        lock.lock().unwrap_or_else(|e| e.into_inner()).stopping = true;
        self.stop.store(true, Ordering::Release);
        // Closing one writer wakes every idle export, including one about to poll.
        // A blocked host call must still finish within the original shutdown bound.
        drop(self.wake.take());
        let deadline = Instant::now() + Duration::from_millis(100);
        while !self.threads.iter().all(JoinHandle::is_finished) {
            if Instant::now() >= deadline {
                let active = lock.lock().unwrap_or_else(|e| e.into_inner()).in_flight;
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!(
                        "FUSE transport threads have not stopped (requests in flight: {active})"
                    ),
                ));
            }
            thread::sleep(Duration::from_millis(1));
        }
        for thread in self.threads.drain(..) {
            if thread.join().is_err() {
                lock.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .reply_error
                    .get_or_insert_with(|| "FUSE transport thread panicked".to_string());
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
        let Bind::Fuse {
            devices,
            mapped_gid,
        } = &bind
        else {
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
        let mapped_gid = *mapped_gid;
        let fds = devices
            .iter()
            .copied()
            .map(duplicate)
            .collect::<io::Result<Vec<_>>>()?;
        let stop = Arc::new(AtomicBool::new(false));
        let (wake, receiver) = UnixStream::pair()?;
        let receiver = Arc::new(receiver);
        let mut active = Active {
            endpoint: Endpoint {
                bind,
                port: None,
                secret: String::new(),
            },
            stop: Arc::clone(&stop),
            wake: Some(wake),
            requests: Arc::new((Mutex::new(Requests::default()), Condvar::new())),
            threads: Vec::new(),
        };
        for (export, fd) in fds.into_iter().enumerate() {
            let requests = Arc::clone(&active.requests);
            let mut state = State::new(Arc::clone(&host), export as u32);
            state.mapped_gid = mapped_gid;
            let state = Arc::new(state);
            let stopped = Arc::clone(&stop);
            let receiver = Arc::clone(&receiver);
            let thread = thread::Builder::new()
                .name(format!("stoop-fuse-{export}"))
                .spawn(move || serve(fd, state, stopped, requests, receiver))?;
            active.threads.push(thread);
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
    #[cfg(feature = "fault-injection")]
    {
        // Fault injection for the review probe: INIT is answered, then the server never
        // answers another request, so a mount that exists but does not serve.
        if opcode != 26 && std::env::var_os("STOOP_TEST_FUSE_NO_REPLY").is_some() {
            return None;
        }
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
    receiver: Arc<UnixStream>,
) {
    let _transport_exit = TransportExit(Arc::clone(&gate));
    let raw = fd.as_raw_fd();
    let mut seen_request = false;
    let mut buffer = vec![0u8; MAX_REQUEST];
    while !stop.load(Ordering::Acquire) {
        let mut fds = [
            libc::pollfd {
                fd: raw,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: receiver.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // Both descriptors stay owned by this worker for the entire call.
        let count = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if count < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        if fds[1].revents != 0 || stop.load(Ordering::Acquire) {
            break;
        }
        let events = fds[0].revents;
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
        if events & libc::POLLIN == 0 {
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
    }
}

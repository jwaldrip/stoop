//! Blocking listener lifecycle for the per-run NFS server.

use crate::overlay::{Bind, Endpoint, Host, Running, Server};
use ring::rand::{SecureRandom, SystemRandom};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::{rpc, xdr};

pub struct NfsServer;

trait Connection: Read + Write + Send {
    fn duplicate(&self) -> io::Result<Box<dyn Connection>>;
    fn shutdown(&self) -> io::Result<()>;
}

impl Connection for TcpStream {
    fn duplicate(&self) -> io::Result<Box<dyn Connection>> {
        Ok(Box::new(self.try_clone()?))
    }
    fn shutdown(&self) -> io::Result<()> {
        TcpStream::shutdown(self, Shutdown::Both)
    }
}
impl Connection for UnixStream {
    fn duplicate(&self) -> io::Result<Box<dyn Connection>> {
        Ok(Box::new(self.try_clone()?))
    }
    fn shutdown(&self) -> io::Result<()> {
        UnixStream::shutdown(self, Shutdown::Both)
    }
}

enum Listener {
    Tcp(TcpListener),
    Unix(UnixListener),
}
impl Listener {
    fn accept(&self) -> io::Result<Box<dyn Connection>> {
        match self {
            Self::Tcp(listener) => {
                let (socket, _) = listener.accept()?;
                socket.set_nonblocking(false)?;
                Ok(Box::new(socket))
            }
            Self::Unix(listener) => {
                let (socket, _) = listener.accept()?;
                socket.set_nonblocking(false)?;
                Ok(Box::new(socket))
            }
        }
    }
    fn nonblocking(&self) -> io::Result<()> {
        match self {
            Self::Tcp(listener) => listener.set_nonblocking(true),
            Self::Unix(listener) => listener.set_nonblocking(true),
        }
    }
}

struct SocketPath {
    path: PathBuf,
    dev: u64,
    ino: u64,
}
impl Drop for SocketPath {
    fn drop(&mut self) {
        if let Ok(meta) = std::fs::symlink_metadata(&self.path) {
            if meta.dev() == self.dev && meta.ino() == self.ino {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

struct Active {
    endpoint: Endpoint,
    stop: Arc<AtomicBool>,
    sockets: Arc<Mutex<std::collections::HashMap<u64, Box<dyn Connection>>>>,
    thread: Option<JoinHandle<()>>,
    socket_path: Option<SocketPath>,
    host: Arc<dyn Host>,
}
impl Running for Active {
    fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
    fn shutdown(&mut self) -> io::Result<()> {
        self.stop.store(true, Ordering::Release);
        if let Ok(sockets) = self.sockets.lock() {
            for socket in sockets.values() {
                let _ = socket.shutdown();
            }
        }
        let joined = match self.thread.take() {
            Some(thread) => thread
                .join()
                .map_err(|_| io::Error::other("NFS listener thread panicked")),
            None => Ok(()),
        };
        // The owner override ends with the server, even when its listener thread panicked.
        self.host.set_no_opens(false);
        joined?;
        self.socket_path.take();
        Ok(())
    }
}
impl Drop for Active {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

impl Server for NfsServer {
    fn start(host: Arc<dyn Host>, bind: Bind) -> io::Result<Box<dyn Running>> {
        Self::start_inner(
            host,
            bind,
            #[cfg(target_os = "macos")]
            None,
        )
    }
}

impl NfsServer {
    #[cfg(target_os = "macos")]
    pub(crate) fn start_counting(
        host: Arc<dyn Host>,
        bind: Bind,
        late: Arc<super::LateWrites>,
    ) -> io::Result<Box<dyn Running>> {
        Self::start_inner(host, bind, Some(late))
    }

    fn start_inner(
        host: Arc<dyn Host>,
        bind: Bind,
        #[cfg(target_os = "macos")] late: Option<Arc<super::LateWrites>>,
    ) -> io::Result<Box<dyn Running>> {
        let mut random = [0u8; 16];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| io::Error::other("random source unavailable"))?;
        let secret = format!(
            "/{}",
            random
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let (listener, port, socket_path) = match &bind {
            Bind::Loopback { port } => {
                let listener =
                    TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port.unwrap_or(0)))?;
                let port = listener.local_addr()?.port();
                (Listener::Tcp(listener), Some(port), None)
            }
            Bind::Address(address) => {
                let listener = TcpListener::bind(address)?;
                let port = listener.local_addr()?.port();
                (Listener::Tcp(listener), Some(port), None)
            }
            Bind::UnixSocket(path) => {
                let listener = UnixListener::bind(path)?;
                let meta = std::fs::symlink_metadata(path)?;
                let guard = SocketPath {
                    path: path.clone(),
                    dev: meta.dev(),
                    ino: meta.ino(),
                };
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
                (Listener::Unix(listener), None, Some(guard))
            }
            Bind::Fuse { .. } => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "NFS requires a network or Unix socket",
                ));
            }
        };
        listener.nonblocking()?;
        let endpoint = Endpoint { bind, port, secret };
        let stop = Arc::new(AtomicBool::new(false));
        let sockets: Arc<Mutex<std::collections::HashMap<u64, Box<dyn Connection>>>> =
            Arc::new(Mutex::new(std::collections::HashMap::new()));
        host.set_no_opens(true);
        #[cfg(target_os = "macos")]
        let served = Arc::new(match late {
            Some(late) => super::virtual_host::VirtualHost::counting(Arc::clone(&host), late),
            None => super::virtual_host::VirtualHost::new(Arc::clone(&host)),
        });
        #[cfg(not(target_os = "macos"))]
        let served = Arc::new(super::virtual_host::VirtualHost::new(Arc::clone(&host)));
        let shared = match super::protocol::State::new(served, endpoint.secret.clone()) {
            Ok(shared) => Arc::new(shared),
            Err(error) => {
                host.set_no_opens(false);
                return Err(error);
            }
        };
        let stopped = Arc::clone(&stop);
        let controls = Arc::clone(&sockets);
        let thread = thread::spawn(move || {
            let mut workers = Vec::new();
            let mut next_connection = 0u64;
            while !stopped.load(Ordering::Acquire) {
                workers.retain(|worker: &JoinHandle<()>| !worker.is_finished());
                match listener.accept() {
                    Ok(mut socket) => {
                        if let Ok(control) = socket.duplicate() {
                            let mut guard = match controls.lock() {
                                Ok(g) => g,
                                Err(_) => break,
                            };
                            if stopped.load(Ordering::Acquire) {
                                let _ = control.shutdown();
                                break;
                            }
                            next_connection = next_connection.wrapping_add(1);
                            let id = next_connection;
                            guard.insert(id, control);
                            drop(guard);
                            let shared = Arc::clone(&shared);
                            let connections = Arc::clone(&controls);
                            workers.push(thread::spawn(move || {
                                while let Ok(record) = xdr::read_record(&mut socket) {
                                    let Ok(reply) = rpc::answer(&record, |call, out| {
                                        shared.dispatch(call, out)
                                    }) else {
                                        break;
                                    };
                                    if xdr::write_record(&mut socket, &reply).is_err() {
                                        break;
                                    }
                                }
                                if let Ok(mut sockets) = connections.lock() {
                                    sockets.remove(&id);
                                }
                            }));
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(_) => break,
                }
            }
            if let Ok(sockets) = controls.lock() {
                for socket in sockets.values() {
                    let _ = socket.shutdown();
                }
            }
            for worker in workers {
                let _ = worker.join();
            }
        });
        Ok(Box::new(Active {
            endpoint,
            stop,
            sockets,
            thread: Some(thread),
            socket_path,
            host,
        }))
    }
}

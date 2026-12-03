#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    File,
    Pipe,
    NamedPipe,
    Socket,
    Device,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Inherited {
    pub(crate) fd: i32,
    pub(crate) kind: Kind,
}

impl fmt::Display for Inherited {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.kind {
            Kind::File => "a file",
            Kind::Pipe => "an open pipe",
            Kind::NamedPipe => "a named pipe",
            Kind::Socket => "a socket",
            Kind::Device => "a device",
            Kind::Unknown => "a descriptor stoop cannot classify",
        };
        if self.fd == 0 {
            write!(f, "standard input is {what}, which a trace cannot see")
        } else {
            write!(
                f,
                "inherited descriptor {} is {what}, which a trace cannot see",
                self.fd
            )
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
struct Entry {
    fd: i32,
    cloexec: bool,
    write_only: bool,
    kind: Option<Kind>,
}

#[cfg(target_os = "linux")]
fn first_data(entries: impl IntoIterator<Item = Entry>) -> Option<Inherited> {
    entries.into_iter().find_map(|entry| {
        if entry.cloexec || entry.fd == 1 || entry.fd == 2 || entry.write_only {
            None
        } else {
            entry.kind.map(|kind| Inherited { fd: entry.fd, kind })
        }
    })
}

#[cfg(target_os = "linux")]
fn classify(fd: i32) -> Option<Kind> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Some(Kind::Unknown);
    }
    if flags & libc::O_ACCMODE == libc::O_WRONLY {
        return None;
    }
    if flags & libc::O_PATH != 0 {
        return Some(Kind::Unknown);
    }
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return Some(Kind::Unknown);
    }
    let stat = unsafe { stat.assume_init() };
    match stat.st_mode & libc::S_IFMT {
        libc::S_IFDIR => None,
        libc::S_IFREG => Some(Kind::File),
        libc::S_IFSOCK => Some(Kind::Socket),
        libc::S_IFCHR => {
            let major = libc::major(stat.st_rdev);
            let minor = libc::minor(stat.st_rdev);
            if (major == 1 && matches!(minor, 3 | 5 | 7 | 8 | 9))
                || matches!(major, 4 | 5 | 136..=143)
            {
                None
            } else {
                Some(Kind::Device)
            }
        }
        libc::S_IFBLK => Some(Kind::Device),
        libc::S_IFIFO => {
            let target = match std::fs::read_link(format!("/proc/self/fd/{fd}")) {
                Ok(target) => target,
                Err(_) => return Some(Kind::Unknown),
            };
            if !target.as_os_str().as_encoded_bytes().starts_with(b"pipe:[") {
                return Some(Kind::NamedPipe);
            }
            let mut pollfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let result = unsafe { libc::poll(&mut pollfd, 1, 0) };
            if result < 0 || pollfd.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
                return Some(Kind::Unknown);
            }
            if pollfd.revents & libc::POLLHUP != 0 {
                let mut available: libc::c_int = 0;
                if unsafe { libc::ioctl(fd, libc::FIONREAD, &mut available) } != 0 {
                    return Some(Kind::Unknown);
                }
                if available == 0 {
                    return None;
                }
            }
            Some(Kind::Pipe)
        }
        _ => Some(Kind::Unknown),
    }
}

#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub(crate) fn inherited() -> Option<Inherited> {
    static INHERITED: std::sync::OnceLock<Option<Inherited>> = std::sync::OnceLock::new();
    *INHERITED.get_or_init(|| {
        let descriptors = match std::fs::read_dir("/proc/self/fd") {
            Ok(descriptors) => descriptors,
            Err(_) => {
                return Some(Inherited {
                    fd: -1,
                    kind: Kind::Unknown,
                })
            }
        };
        let mut entries = Vec::new();
        for entry in descriptors {
            let fd = match entry
                .ok()
                .and_then(|entry| entry.file_name().to_str()?.parse::<i32>().ok())
            {
                Some(fd) => fd,
                None => {
                    return Some(Inherited {
                        fd: -1,
                        kind: Kind::Unknown,
                    })
                }
            };
            if fd == 1 || fd == 2 {
                continue;
            }
            let status_flags = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))
                .ok()
                .and_then(|info| {
                    info.lines()
                        .find_map(|line| line.strip_prefix("flags:"))
                        .and_then(|flags| i32::from_str_radix(flags.trim(), 8).ok())
                });
            let Some(status_flags) = status_flags else {
                entries.push(Entry {
                    fd,
                    cloexec: false,
                    write_only: false,
                    kind: Some(Kind::Unknown),
                });
                continue;
            };
            let cloexec = status_flags & libc::O_CLOEXEC != 0;
            let write_only = status_flags & libc::O_ACCMODE == libc::O_WRONLY;
            entries.push(Entry {
                fd,
                cloexec,
                write_only,
                kind: if cloexec || write_only {
                    None
                } else {
                    classify(fd)
                },
            });
        }
        entries.sort_unstable_by_key(|entry| entry.fd);
        first_data(entries)
    })
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn inherited() -> Option<Inherited> {
    None
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::{classify, first_data, Entry, Inherited, Kind};
    use std::fs::{File, OpenOptions};
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;

    fn owned(fd: i32) -> OwnedFd {
        assert!(fd >= 0, "{}", std::io::Error::last_os_error());
        unsafe { OwnedFd::from_raw_fd(fd) }
    }

    fn pipe() -> (OwnedFd, OwnedFd) {
        let mut fds = [-1; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        (owned(fds[0]), owned(fds[1]))
    }

    #[test]
    fn files_devices_and_directories() {
        for path in ["/dev/null", "/dev/zero", "/dev/urandom"] {
            let f = File::open(path).unwrap();
            assert_eq!(classify(f.as_raw_fd()), None, "{path}");
        }
        let pty = owned(unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) });
        assert_eq!(classify(pty.as_raw_fd()), None);
        let dir = File::open(std::env::temp_dir()).unwrap();
        assert_eq!(classify(dir.as_raw_fd()), None);
        let path = std::env::temp_dir().join(format!("stoop-fds-file-{}", std::process::id()));
        let file = File::create(&path).unwrap();
        assert_eq!(classify(file.as_raw_fd()), None);
        let readable = File::open(&path).unwrap();
        assert_eq!(classify(readable.as_raw_fd()), Some(Kind::File));
        let writable = OpenOptions::new().write(true).open(&path).unwrap();
        assert_eq!(classify(writable.as_raw_fd()), None);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn anonymous_pipe_states() {
        const CHILD: &str = "STOOP_TEST_ANONYMOUS_PIPE_STATES_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "run::units::fds::tests::anonymous_pipe_states",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout)
                        .contains("test result: ok. 1 passed;"),
                "stdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let (read, write) = pipe();
        assert_eq!(classify(read.as_raw_fd()), Some(Kind::Pipe));
        drop(write);
        assert_eq!(classify(read.as_raw_fd()), None);
        let (read, write) = pipe();
        let mut write = File::from(write);
        write.write_all(b"x").unwrap();
        drop(write);
        assert_eq!(classify(read.as_raw_fd()), Some(Kind::Pipe));
    }

    #[test]
    fn socket_fifo_and_anonymous_inode() {
        let (a, _b) = UnixStream::pair().unwrap();
        assert_eq!(classify(a.as_raw_fd()), Some(Kind::Socket));
        let path = std::env::temp_dir().join(format!("stoop-fds-fifo-{}", std::process::id()));
        let cpath = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
        let fifo = owned(unsafe { libc::open(cpath.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK) });
        assert_eq!(classify(fifo.as_raw_fd()), Some(Kind::NamedPipe));
        std::fs::remove_file(path).unwrap();
        let event = owned(unsafe { libc::eventfd(0, 0) });
        assert_eq!(classify(event.as_raw_fd()), Some(Kind::Unknown));
    }

    #[test]
    fn refusal_displays_each_kind() {
        for (kind, what) in [
            (Kind::File, "a file"),
            (Kind::Pipe, "an open pipe"),
            (Kind::NamedPipe, "a named pipe"),
            (Kind::Socket, "a socket"),
            (Kind::Device, "a device"),
            (Kind::Unknown, "a descriptor stoop cannot classify"),
        ] {
            assert_eq!(
                Inherited { fd: 0, kind }.to_string(),
                format!("standard input is {what}, which a trace cannot see")
            );
            assert_eq!(
                Inherited { fd: 5, kind }.to_string(),
                format!("inherited descriptor 5 is {what}, which a trace cannot see")
            );
        }
        assert_eq!(classify(-1), Some(Kind::Unknown));
    }

    #[test]
    fn first_data_skips_cloexec_and_standard_output() {
        let entries = [
            Entry {
                fd: 5,
                cloexec: true,
                write_only: false,
                kind: Some(Kind::File),
            },
            Entry {
                fd: 1,
                cloexec: false,
                write_only: false,
                kind: Some(Kind::Socket),
            },
            Entry {
                fd: 2,
                cloexec: false,
                write_only: false,
                kind: Some(Kind::Socket),
            },
            Entry {
                fd: 6,
                cloexec: false,
                write_only: true,
                kind: Some(Kind::Pipe),
            },
            Entry {
                fd: 7,
                cloexec: false,
                write_only: false,
                kind: None,
            },
            Entry {
                fd: 8,
                cloexec: false,
                write_only: false,
                kind: Some(Kind::Device),
            },
        ];
        assert_eq!(
            first_data(entries),
            Some(Inherited {
                fd: 8,
                kind: Kind::Device
            })
        );
        assert_eq!(first_data(entries[..5].iter().copied()), None);
    }
}

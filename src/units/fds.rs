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

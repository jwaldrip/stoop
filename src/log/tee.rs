//! Stream a command's output to its original destinations while recording a bounded log.

use super::{Body, Recorder, Stream, DRAIN, HEAD, TAIL};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Instant;

static ACTIVE: AtomicBool = AtomicBool::new(false);
static SAVED_OUT: AtomicI32 = AtomicI32::new(-1);
static SAVED_ERR: AtomicI32 = AtomicI32::new(-1);

struct State {
    recorder: Option<Recorder>,
    remaining: usize,
    broken: [bool; 2],
}

type Shared = Arc<(Mutex<State>, Condvar)>;

pub(crate) struct Tee {
    state: Shared,
    readers: Vec<JoinHandle<()>>,
}

fn error(action: &str) -> String {
    format!("{action}: {}", io::Error::last_os_error())
}

fn duplicate(fd: RawFd) -> Result<OwnedFd, String> {
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 10) };
    if copy < 0 {
        Err(error("could not save output descriptor"))
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(copy) })
    }
}

fn pipe() -> Result<(OwnedFd, OwnedFd), String> {
    let mut fds = [-1; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } < 0 {
        return Err(error("could not create output pipe"));
    }
    let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    for fd in [read.as_raw_fd(), write.as_raw_fd()] {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(error("could not protect output pipe"));
        }
    }
    Ok((read, write))
}

fn same_destination() -> Result<bool, String> {
    let mut out = std::mem::MaybeUninit::<libc::stat>::uninit();
    let mut err = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(1, out.as_mut_ptr()) } < 0
        || unsafe { libc::fstat(2, err.as_mut_ptr()) } < 0
    {
        return Err(error("could not inspect output descriptors"));
    }
    let (out, err) = unsafe { (out.assume_init(), err.assume_init()) };
    Ok(out.st_dev == err.st_dev && out.st_ino == err.st_ino)
}

fn forward(fd: RawFd, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if written > 0 {
            bytes = &bytes[written as usize..];
            continue;
        }
        if written == 0 {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
        let err = io::Error::last_os_error();
        match err.kind() {
            io::ErrorKind::Interrupted => continue,
            io::ErrorKind::WouldBlock => {
                let mut poll = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                loop {
                    if unsafe { libc::poll(&mut poll, 1, -1) } >= 0 {
                        break;
                    }
                    let err = io::Error::last_os_error();
                    if err.kind() != io::ErrorKind::Interrupted {
                        return Err(err);
                    }
                }
            }
            _ => return Err(err),
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
type StopSlot = Option<Arc<crate::overlay::stop::StopGate>>;
#[cfg(not(target_os = "linux"))]
struct StopSlot;

fn reader(read: OwnedFd, destination: OwnedFd, stream: Stream, state: Shared, stop: StopSlot) {
    #[cfg(not(target_os = "linux"))]
    let StopSlot = stop;
    let mut bytes = [0u8; 64 * 1024];
    let mut broken = false;
    loop {
        let n = unsafe { libc::read(read.as_raw_fd(), bytes.as_mut_ptr().cast(), bytes.len()) };
        if n == 0 {
            break;
        }
        if n < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            #[cfg(target_os = "linux")]
            if let Some(stop) = &stop {
                stop.mark_output_broken();
            }
            broken = true;
            break;
        }
        let chunk = &bytes[..n as usize];
        #[cfg(target_os = "linux")]
        let permit = match stop.as_ref().map(|gate| gate.output(stream, chunk.len())) {
            Some(crate::overlay::stop::OutputDecision::Discard) => continue,
            Some(crate::overlay::stop::OutputDecision::Forward(permit)) => Some(permit),
            None => None,
        };
        if forward(destination.as_raw_fd(), chunk).is_err() {
            #[cfg(target_os = "linux")]
            if let Some(mut permit) = permit {
                permit.mark_broken();
            }
            broken = true;
            break;
        }
        #[cfg(target_os = "linux")]
        drop(permit);
        let mut guard = state.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(recorder) = &mut guard.recorder {
            recorder.push(stream, chunk);
        }
    }
    // Close before announcing completion, so writers see a closed reader immediately.
    drop(read);
    let mut guard = state.0.lock().unwrap_or_else(|e| e.into_inner());
    if broken {
        guard.broken[usize::from(stream == Stream::Err)] = true;
    }
    guard.remaining -= 1;
    state.1.notify_all();
}

impl Tee {
    /// Err means nothing was changed and the command runs uncaptured.
    pub(crate) fn start() -> Result<Tee, String> {
        #[cfg(target_os = "linux")]
        let stop = crate::overlay::stop::current();
        #[cfg(not(target_os = "linux"))]
        let stop = StopSlot;
        io::stdout()
            .flush()
            .map_err(|e| format!("could not flush stdout: {e}"))?;
        io::stderr()
            .flush()
            .map_err(|e| format!("could not flush stderr: {e}"))?;
        if ACTIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err("output capture is already active".into());
        }
        let result = Self::start_inner(stop);
        if result.is_err() {
            release_streams();
        }
        result
    }

    fn start_inner(stop: StopSlot) -> Result<Tee, String> {
        let merged = same_destination()?;
        let out = duplicate(1)?;
        let err = duplicate(2)?;
        let (out_read, out_write) = pipe()?;
        let err_pipe = if merged { None } else { Some(pipe()?) };
        let out_destination = duplicate(out.as_raw_fd())?;
        let err_destination = if merged {
            None
        } else {
            Some(duplicate(err.as_raw_fd())?)
        };
        let state: Shared = Arc::new((
            Mutex::new(State {
                recorder: Some(Recorder::new(HEAD, TAIL)),
                remaining: if merged { 1 } else { 2 },
                broken: [false; 2],
            }),
            Condvar::new(),
        ));
        let mut readers = Vec::with_capacity(if merged { 1 } else { 2 });
        let shared = Arc::clone(&state);
        #[cfg(target_os = "linux")]
        let err_stop = stop.clone();
        #[cfg(not(target_os = "linux"))]
        let err_stop = StopSlot;
        readers.push(
            thread::Builder::new()
                .name("stoop-stdout".into())
                .spawn(move || {
                    reader(
                        out_read,
                        out_destination,
                        if merged { Stream::Both } else { Stream::Out },
                        shared,
                        stop,
                    );
                })
                .map_err(|e| format!("could not start output reader: {e}"))?,
        );
        if let (Some((err_read, err_write)), Some(destination)) = (err_pipe, err_destination) {
            let shared = Arc::clone(&state);
            readers.push(
                thread::Builder::new()
                    .name("stoop-stderr".into())
                    .spawn(move || {
                        reader(err_read, destination, Stream::Err, shared, err_stop);
                    })
                    .map_err(|e| format!("could not start output reader: {e}"))?,
            );
            SAVED_OUT.store(std::os::fd::IntoRawFd::into_raw_fd(out), Ordering::Release);
            SAVED_ERR.store(std::os::fd::IntoRawFd::into_raw_fd(err), Ordering::Release);
            if unsafe { libc::dup2(out_write.as_raw_fd(), 1) } < 0
                || unsafe { libc::dup2(err_write.as_raw_fd(), 2) } < 0
            {
                return Err(error("could not redirect output"));
            }
        } else {
            SAVED_OUT.store(std::os::fd::IntoRawFd::into_raw_fd(out), Ordering::Release);
            SAVED_ERR.store(std::os::fd::IntoRawFd::into_raw_fd(err), Ordering::Release);
            if unsafe { libc::dup2(out_write.as_raw_fd(), 1) } < 0
                || unsafe { libc::dup2(out_write.as_raw_fd(), 2) } < 0
            {
                return Err(error("could not redirect output"));
            }
        }
        Ok(Tee { state, readers })
    }

    /// Restores output, then drains the readers for at most `DRAIN`.
    pub(crate) fn finish(self) -> Result<Body, String> {
        release_streams();
        let deadline = Instant::now() + DRAIN;
        let mut guard = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
        while guard.remaining != 0 {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                guard.recorder = None;
                return Err(
                    "a process the command started still holds stdout or stderr open".into(),
                );
            };
            let (next, _) = self
                .state
                .1
                .wait_timeout(guard, remaining)
                .unwrap_or_else(|e| e.into_inner());
            guard = next;
        }
        if guard.broken[0] {
            return Err("the reader of stdout closed it before the command finished".into());
        }
        if guard.broken[1] {
            return Err("the reader of stderr closed it before the command finished".into());
        }
        let recorded = guard
            .recorder
            .take()
            .expect("recorder remains until drain")
            .finish();
        drop(guard);
        for reader in self.readers {
            if reader.join().is_err() {
                return Err("an output reader failed".into());
            }
        }
        if let Some(reason) = recorded.refusal {
            return Err(reason.into());
        }
        Ok(recorded.body)
    }
}

/// Restore descriptors without waiting, including when called from a panic hook.
pub(crate) fn release_streams() {
    for (saved, target) in [(&SAVED_OUT, 1), (&SAVED_ERR, 2)] {
        let fd = saved.swap(-1, Ordering::AcqRel);
        if fd >= 0 {
            unsafe {
                libc::dup2(fd, target);
                libc::close(fd);
            }
        }
    }
    ACTIVE.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom};
    use std::process::{Command, Stdio};
    use std::time::Duration;

    const CHILD: &str = "log::tee::tests::child";
    const FLAG: &str = "STOOP_TEE_CHILD";

    fn command(mode: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", CHILD, "--nocapture", "--test-threads=1"]);
        command.env(FLAG, mode);
        command
    }

    fn write_fd(fd: RawFd, bytes: &[u8]) {
        forward(fd, bytes).unwrap();
    }

    fn records(body: &Body, stream: Stream) -> Vec<u8> {
        body.records
            .iter()
            .filter(|(s, _)| *s == stream)
            .flat_map(|(_, bytes)| bytes.iter().copied())
            .collect()
    }

    fn descriptor_count() -> usize {
        (10..512)
            .filter(|fd| unsafe { libc::fcntl(*fd, libc::F_GETFD) } >= 0)
            .count()
    }

    #[test]
    fn child() {
        let Ok(mode) = std::env::var(FLAG) else {
            return;
        };
        if mode == "control" {
            write_fd(1, b"tee-out-marker\n");
            write_fd(2, b"tee-err-marker\n");
            return;
        }
        release_streams();
        release_streams();
        let before = descriptor_count();
        let flags = unsafe { libc::fcntl(1, libc::F_GETFL) };
        if mode == "nonblock" {
            assert!(flags >= 0);
            assert_eq!(
                unsafe { libc::fcntl(1, libc::F_SETFL, flags | libc::O_NONBLOCK) },
                0
            );
        }
        let tee = Tee::start().unwrap();
        match mode.as_str() {
            "distinct" => {
                write_fd(1, b"tee-out-marker\n");
                write_fd(2, b"tee-err-marker\n");
                let body = tee.finish().unwrap();
                assert_eq!(records(&body, Stream::Out), b"tee-out-marker\n");
                assert_eq!(records(&body, Stream::Err), b"tee-err-marker\n");
            }
            "merged" => {
                write_fd(1, b"first\n");
                write_fd(2, b"second\n");
                write_fd(1, b"third\n");
                let body = tee.finish().unwrap();
                assert_eq!(
                    body.records,
                    vec![(Stream::Both, b"first\nsecond\nthird\n".to_vec())]
                );
            }
            "broken" => {
                write_fd(1, b"ready\n");
                let mut writer = Command::new("yes")
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap();
                let status = writer.wait().unwrap();
                assert!(!status.success());
                assert_eq!(
                    tee.finish().unwrap_err(),
                    "the reader of stdout closed it before the command finished"
                );
                write_fd(2, b"broken-check-passed\n");
                std::process::exit(0);
            }
            "linger" => {
                let mut sleeper = Command::new("sleep")
                    .arg("30")
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit())
                    .spawn()
                    .unwrap();
                let start = Instant::now();
                let result = tee.finish();
                let elapsed = start.elapsed();
                write_fd(1, b"restored-out\n");
                write_fd(2, b"restored-err\n");
                sleeper.kill().unwrap();
                sleeper.wait().unwrap();
                assert_eq!(
                    result.unwrap_err(),
                    "a process the command started still holds stdout or stderr open"
                );
                assert!(elapsed < DRAIN + Duration::from_secs(1));
                return;
            }
            "empty" => {
                assert!(tee.finish().unwrap().records.is_empty());
            }
            "nul" => {
                write_fd(1, b"one\0two");
                assert_eq!(
                    tee.finish().unwrap_err(),
                    "it holds a NUL byte, so it is data rather than a log"
                );
            }
            "mask" => {
                write_fd(1, b"::add-mask::x\n");
                assert_eq!(
                    tee.finish().unwrap_err(),
                    "it holds a workflow add-mask command, which a replay cannot honor"
                );
            }
            "ordinary" => {
                write_fd(1, b"mention add-mask here\n");
                assert_eq!(
                    records(&tee.finish().unwrap(), Stream::Out),
                    b"mention add-mask here\n"
                );
            }
            "large" => {
                let chunk = [b'x'; 64 * 1024];
                for _ in 0..320 {
                    write_fd(1, &chunk);
                }
                let body = tee.finish().unwrap();
                let kept: usize = body.records.iter().map(|(_, bytes)| bytes.len()).sum();
                assert_eq!(kept, HEAD + TAIL);
                assert_eq!(kept as u64 + body.elided_at.unwrap().1, 20 * 1024 * 1024);
            }
            "nonblock" => {
                write_fd(2, b"nonblock-ready\n");
                let chunk = [b'z'; 64 * 1024];
                for _ in 0..16 {
                    write_fd(1, &chunk);
                }
                let body = tee.finish().unwrap();
                assert_eq!(records(&body, Stream::Out).len(), 1024 * 1024);
                assert_eq!(unsafe { libc::fcntl(1, libc::F_SETFL, flags) }, 0);
            }
            "release" => {
                write_fd(1, b"captured-out\n");
                release_streams();
                release_streams();
                write_fd(1, b"released-out\n");
                write_fd(2, b"released-err\n");
                let body = tee.finish().unwrap();
                assert_eq!(records(&body, Stream::Out), b"captured-out\n");
                assert!(records(&body, Stream::Err).is_empty());
            }
            _ => panic!("unknown child mode"),
        }
        assert_eq!(
            descriptor_count(),
            before,
            "saved descriptors must be closed"
        );
        assert!(unsafe { libc::fcntl(1, libc::F_GETFD) } >= 0);
        assert!(unsafe { libc::fcntl(2, libc::F_GETFD) } >= 0);
    }

    fn output(mode: &str) -> std::process::Output {
        let output = command(mode).output().unwrap();
        assert!(
            output.status.success(),
            "{mode}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    #[test]
    fn distinct_streams_are_forwarded_and_recorded() {
        for mode in ["control", "distinct"] {
            let output = output(mode);
            assert!(output
                .stdout
                .windows(b"tee-out-marker\n".len())
                .any(|s| s == b"tee-out-marker\n"));
            assert!(output
                .stderr
                .windows(b"tee-err-marker\n".len())
                .any(|s| s == b"tee-err-marker\n"));
        }
    }

    #[test]
    fn shared_destination_keeps_order() {
        let path = std::env::temp_dir().join(format!("stoop-tee-merged-{}", std::process::id()));
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        let status = command("merged")
            .stdout(file.try_clone().unwrap())
            .stderr(file.try_clone().unwrap())
            .status()
            .unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut text = String::new();
        file.read_to_string(&mut text).unwrap();
        std::fs::remove_file(path).unwrap();
        assert!(status.success(), "{text}");
        assert!(text.contains("first\nsecond\nthird\n"), "{text}");
    }

    #[test]
    fn closing_original_reader_stops_writer() {
        let mut child = command("broken")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let mut bytes = [0; 1];
        while stdout.read(&mut bytes).unwrap() != 0 && bytes[0] != b'\n' {}
        // The test harness may have written a line first; close after the child's ready marker.
        let mut line = Vec::new();
        loop {
            if stdout.read(&mut bytes).unwrap() == 0 {
                panic!("child ended before ready");
            }
            line.push(bytes[0]);
            if line.ends_with(b"ready\n") {
                break;
            }
        }
        drop(stdout);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                let mut stderr = String::new();
                child
                    .stderr
                    .take()
                    .unwrap()
                    .read_to_string(&mut stderr)
                    .unwrap();
                assert!(status.success(), "{stderr}");
                assert!(stderr.contains("broken-check-passed"), "{stderr}");
                break;
            }
            if Instant::now() >= deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("writer did not stop after the reader closed");
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn lingering_writer_times_out_and_descriptors_are_restored() {
        output("empty");
        let output = output("linger");
        assert!(output
            .stdout
            .windows(b"restored-out\n".len())
            .any(|s| s == b"restored-out\n"));
        assert!(output
            .stderr
            .windows(b"restored-err\n".len())
            .any(|s| s == b"restored-err\n"));
    }

    #[test]
    fn nul_is_refused() {
        output("ordinary");
        output("nul");
    }

    #[test]
    fn mask_command_is_refused() {
        output("ordinary");
        output("mask");
    }

    #[test]
    fn large_output_is_forwarded_and_bounded() {
        let output = output("large");
        assert_eq!(
            output.stdout.iter().filter(|byte| **byte == b'x').count(),
            20 * 1024 * 1024
        );
    }

    #[test]
    fn nonblocking_destination_is_retried_after_it_fills() {
        let mut child = command("nonblock")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let mut ready = [0; 15];
        stderr.read_exact(&mut ready).unwrap();
        assert_eq!(&ready, b"nonblock-ready\n");
        thread::sleep(Duration::from_millis(100));
        let result = child.wait_with_output().unwrap();
        let mut errors = String::new();
        stderr.read_to_string(&mut errors).unwrap();
        assert!(result.status.success(), "{errors}");
        assert_eq!(
            result.stdout.iter().filter(|byte| **byte == b'z').count(),
            1024 * 1024
        );
    }

    #[test]
    fn panic_release_restores_original_descriptors() {
        let output = output("release");
        assert!(output
            .stdout
            .windows(b"released-out\n".len())
            .any(|s| s == b"released-out\n"));
        assert!(output
            .stderr
            .windows(b"released-err\n".len())
            .any(|s| s == b"released-err\n"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn committed_stop_discards_held_output_and_natural_exit_forwards_once() {
        use crate::overlay::stop::StopGate;
        use std::os::unix::net::UnixStream;

        for natural in [false, true] {
            let (out_read, out_write) = pipe().unwrap();
            let (dest_read, dest_write) = pipe().unwrap();
            let gate = StopGate::new();
            let (_helper_end, parent_end) = UnixStream::pair().unwrap();
            gate.begin_attempt(None);
            gate.mark_started(parent_end);
            assert!(gate.try_stop());

            let state: Shared = Arc::new((
                Mutex::new(State {
                    recorder: Some(Recorder::new(HEAD, TAIL)),
                    remaining: 1,
                    broken: [false; 2],
                }),
                Condvar::new(),
            ));
            let reader_state = Arc::clone(&state);
            let reader_gate = Some(Arc::clone(&gate));
            let handle = thread::spawn(move || {
                reader(out_read, dest_write, Stream::Out, reader_state, reader_gate);
            });

            write_fd(out_write.as_raw_fd(), b"held-bytes");
            drop(out_write);
            std::thread::sleep(Duration::from_millis(25));

            if natural {
                gate.mark_exited();
                gate.mark_stopped();
                assert!(!gate.finish_attempt(true, false, true));
                assert!(!gate.stopped());
            } else {
                gate.mark_stopped();
                gate.mark_kill_confirmed();
                assert!(gate.finish_attempt(false, false, true));
                assert!(gate.stopped());
            }

            handle.join().unwrap();
            let mut dest_file = std::fs::File::from(dest_read);
            let mut forwarded = Vec::new();
            dest_file.read_to_end(&mut forwarded).unwrap();
            let body = state
                .0
                .lock()
                .unwrap()
                .recorder
                .take()
                .unwrap()
                .finish()
                .body;
            let recorded = records(&body, Stream::Out);
            if natural {
                assert_eq!(forwarded, b"held-bytes");
                assert_eq!(recorded, b"held-bytes");
            } else {
                assert!(forwarded.is_empty());
                assert!(recorded.is_empty());
            }
        }
    }
}

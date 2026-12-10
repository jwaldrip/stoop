//! Kill-on-close job supervision for a command and its descendants.

use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, ExitStatus};
use std::thread;
use std::time::Duration;

#[repr(C)]
struct BasicLimits {
    process_time: i64,
    job_time: i64,
    flags: u32,
    min_working_set: usize,
    max_working_set: usize,
    active_processes: u32,
    affinity: usize,
    priority: u32,
    scheduling: u32,
}
#[repr(C)]
struct IoCounters {
    read_ops: u64,
    write_ops: u64,
    other_ops: u64,
    read_bytes: u64,
    write_bytes: u64,
    other_bytes: u64,
}
#[repr(C)]
struct ExtendedLimits {
    basic: BasicLimits,
    io: IoCounters,
    process_memory: usize,
    job_memory: usize,
    peak_process_memory: usize,
    peak_job_memory: usize,
}

#[repr(C)]
struct BasicAccounting {
    total_user: i64,
    total_kernel: i64,
    period_user: i64,
    period_kernel: i64,
    page_faults: u32,
    total_processes: u32,
    active_processes: u32,
    terminated_processes: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> *mut c_void;
    fn SetInformationJobObject(
        job: *mut c_void,
        class: i32,
        info: *const c_void,
        length: u32,
    ) -> i32;
    fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
    fn QueryInformationJobObject(
        job: *mut c_void,
        class: i32,
        info: *mut c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
    fn TerminateJobObject(job: *mut c_void, exit_code: u32) -> i32;
    fn CloseHandle(handle: *mut c_void) -> i32;
}
#[link(name = "ntdll")]
extern "system" {
    fn NtResumeProcess(process: *mut c_void) -> i32;
    fn RtlNtStatusToDosError(status: i32) -> u32;
}

struct Job(*mut c_void);
impl Drop for Job {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}
impl Job {
    fn new() -> io::Result<Self> {
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = Self(handle);
        let mut limits: ExtendedLimits = unsafe { std::mem::zeroed() };
        limits.basic.flags = 0x0000_2000;
        let ok = unsafe {
            SetInformationJobObject(
                job.0,
                9,
                (&limits as *const ExtendedLimits).cast(),
                size_of::<ExtendedLimits>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    fn active_processes(&self) -> io::Result<u32> {
        let mut accounting: BasicAccounting = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            QueryInformationJobObject(
                self.0,
                1,
                (&mut accounting as *mut BasicAccounting).cast(),
                size_of::<BasicAccounting>() as u32,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(accounting.active_processes)
        }
    }

    fn stop_descendants(&self) -> io::Result<()> {
        if self.active_processes()? == 0 {
            return Ok(());
        }
        let started = std::time::Instant::now();
        if unsafe { TerminateJobObject(self.0, 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // Forty terminated-child samples rounded to 0 ms (job 149296919508).
        // The 5-second bound refuses the proof if our own processes do not stop.
        while self.active_processes()? != 0 {
            if started.elapsed() >= Duration::from_secs(5) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the command's own processes did not stop in time",
                ));
            }
            thread::sleep(Duration::from_millis(5));
        }
        if std::env::var_os("STOOP_DEBUG").is_some() {
            eprintln!(
                "stoop: windows overlay: job processes stopped in {} ms",
                started.elapsed().as_millis()
            );
        }
        Ok(())
    }
}

/// Start suspended so no descendant can escape the job before assignment.
pub(super) fn run(
    command: &mut Command,
    guard: &mut Child,
) -> Result<(ExitStatus, Option<io::Error>), (io::Error, bool)> {
    let job = Job::new().map_err(|error| (error, false))?;
    command.creation_flags(0x0000_0004);
    let mut child = command.spawn().map_err(|error| (error, false))?;
    let handle = child.as_raw_handle();
    if unsafe { AssignProcessToJobObject(job.0, handle) } == 0 {
        let error = io::Error::last_os_error();
        let _ = child.kill();
        let _ = child.wait();
        return Err((error, false));
    }
    let resumed = unsafe { NtResumeProcess(handle) };
    if resumed < 0 {
        let error = io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(resumed) } as i32);
        drop(job);
        let _ = child.wait();
        return Err((error, false));
    }
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok((status, job.stop_descendants().err())),
            Ok(None) => {}
            Err(error) => return Err((error, true)),
        }
        match guard.try_wait() {
            Ok(Some(_)) => {
                return Err((
                    io::Error::other("overlay watchdog exited before teardown"),
                    true,
                ))
            }
            Ok(None) => {}
            Err(error) => return Err((error, true)),
        }
        thread::sleep(Duration::from_millis(50));
    }
}

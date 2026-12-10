//! NFSv3 protocol implementation.
#![cfg(unix)]

mod attr;
mod directory;
mod dispatch;
mod file;
mod handle;
mod namespace;
mod protocol;
mod rpc;
mod server;
mod virtual_host;
mod xdr;

#[cfg(test)]
mod test_host;
#[cfg(test)]
mod tests;

#[allow(unused_imports)]
pub use server::NfsServer;

#[cfg(target_os = "macos")]
pub(crate) fn monotonic_nanos() -> std::io::Result<u64> {
    let mut value = std::mem::MaybeUninit::<libc::timespec>::uninit();
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, value.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let value = unsafe { value.assume_init() };
    Ok((value.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(value.tv_nsec as u64))
}

#[cfg(target_os = "macos")]
#[derive(Default)]
pub(crate) struct LateWrites {
    latest: std::sync::atomic::AtomicU64,
    samples: std::sync::Mutex<std::collections::VecDeque<(u64, bool)>>,
}

#[cfg(target_os = "macos")]
impl LateWrites {
    fn changed(&self, failed: bool) {
        let now = monotonic_nanos().unwrap_or(u64::MAX);
        self.latest
            .fetch_max(now, std::sync::atomic::Ordering::SeqCst);
        if std::env::var_os("STOOP_DEBUG").is_some() {
            let mut samples = self.samples.lock().unwrap_or_else(|e| e.into_inner());
            // Keep the newest 4,096 debug samples.
            if samples.len() == 4096 {
                samples.pop_front();
            }
            samples.push_back((now, failed));
        }
    }

    pub(crate) fn latest(&self) -> u64 {
        self.latest.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn set_latest_for_test(&self, when: u64) {
        self.latest.store(when, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn counts_after(&self, ended: u64) -> (usize, usize) {
        let samples = self.samples.lock().unwrap_or_else(|e| e.into_inner());
        samples
            .iter()
            .filter(|&&(when, _)| when > ended)
            .fold((0, 0), |(total, failed), &(_, did_fail)| {
                (total + 1, failed + usize::from(did_fail))
            })
    }
}

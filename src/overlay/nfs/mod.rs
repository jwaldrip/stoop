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

#[cfg(target_os = "macos")]
std::thread_local! {
    static PROBE_PROCEDURE: std::cell::Cell<u32> = const { std::cell::Cell::new(u32::MAX) };
}

#[cfg(target_os = "macos")]
fn set_probe_procedure(procedure: u32) {
    PROBE_PROCEDURE.with(|current| current.set(procedure));
}

#[cfg(target_os = "macos")]
pub(super) fn probe_context() -> (&'static str, u128) {
    let procedure = PROBE_PROCEDURE.with(|current| match current.get() {
        1 => "GETATTR",
        3 => "LOOKUP",
        4 => "ACCESS",
        5 => "READLINK",
        6 => "READ",
        16 => "READDIR",
        17 => "READDIRPLUS",
        _ => "OTHER",
    });
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros();
    (procedure, time)
}

#[cfg(test)]
mod test_host;
#[cfg(test)]
mod tests;

#[allow(unused_imports)]
pub use server::NfsServer;

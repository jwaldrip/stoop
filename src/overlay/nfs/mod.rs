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

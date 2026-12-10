//! Linux FUSE protocol frontend.

mod dispatch;
mod server;
mod state;
mod wire;

#[cfg(test)]
mod tests;

pub struct FuseServer;

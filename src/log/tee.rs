//! Capture of a command's stdout and stderr by swapping this process's file descriptors 1 and 2.
//!
//! Slice S2 fills this in. The contract is in `docs/plans/outputs/log-replay.md` and in the module
//! comment of `log/mod.rs`.

use super::Body;

/// A capture in progress. While it exists, fd 1 and fd 2 of this process are pipes that a reader
/// thread copies, unchanged and without delay, to the descriptors that were there before.
pub(crate) struct Tee;

impl Tee {
    /// Starts capturing. `Err` means nothing was changed and the command runs uncaptured.
    pub(crate) fn start() -> Result<Tee, String> {
        unimplemented!("slice S2")
    }

    /// Puts fd 1 and fd 2 back, waits (at most `DRAIN`) for the command's output to reach end of
    /// file and returns what was recorded, or why no log is kept.
    pub(crate) fn finish(self) -> Result<Body, String> {
        unimplemented!("slice S2")
    }
}

/// Puts fd 1 and fd 2 back without waiting, for a panic that is about to write to stderr.
pub(crate) fn release_streams() {}

//! Replay of a stored log onto the real stdout and stderr.
//!
//! Slice S3 fills this in. The contract is in `docs/plans/outputs/log-replay.md` and in the module
//! comment of `log/mod.rs`.

use super::Body;
use std::io::{self, Write};

/// Writes `body` as the command wrote it: stdout records to `out`, stderr records to `err`, `Both`
/// records to `out`, in order. Where bytes were left out it writes one line to `err`:
/// `stoop: N bytes of the log left out here`. Every byte on the way out is made safe for a log
/// the GitHub Actions runner reads: see `docs/plans/outputs/log-replay.md`.
pub(crate) fn replay(body: &Body, out: &mut dyn Write, err: &mut dyn Write) -> io::Result<()> {
    let _ = (body, out, err);
    unimplemented!("slice S3")
}

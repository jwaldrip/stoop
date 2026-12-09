//! Complete a host observation with the command's exit status.

use super::host_unix::UnixHost;
use crate::trace::{ExitKind, Trace};

pub(crate) fn into_trace(host: UnixHost, status: i32, exit_kind: ExitKind) -> Trace {
    let mut trace = host.finish();
    trace.status = status;
    trace.exit_kind = exit_kind;
    trace
}

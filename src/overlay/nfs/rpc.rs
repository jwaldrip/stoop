//! ONC RPC version 2 request and reply framing for NFS and MOUNT.
//!
//! Based on the MIT-licensed ovnfs nfs/rpc.go implementation.

use super::xdr::{Decoder, Encoder};
use std::io;

const AUTH_NONE: u32 = 0;
const AUTH_SYS: u32 = 1;
const MAX_AUTH_BYTES: usize = 400;

pub(super) struct Call<'a> {
    pub(super) program: u32,
    pub(super) version: u32,
    pub(super) procedure: u32,
    pub(super) args: Decoder<'a>,
}

pub(super) enum Accept {
    Success,
    ProgramUnavailable,
    ProgramMismatch { low: u32, high: u32 },
    ProcedureUnavailable,
    GarbageArguments,
    SystemError,
}

/// Returns a complete RPC reply or an error for a malformed call.
pub(super) fn answer<F>(bytes: &[u8], dispatch: F) -> io::Result<Vec<u8>>
where
    F: FnOnce(Call<'_>, &mut Encoder) -> Accept,
{
    let mut input = Decoder::new(bytes);
    let xid = input.u32()?;
    if input.u32()? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "RPC message is not a call",
        ));
    }
    let rpc_version = input.u32()?;
    let program = input.u32()?;
    let version = input.u32()?;
    let procedure = input.u32()?;
    let flavor = input.u32()?;
    input.opaque(MAX_AUTH_BYTES)?;
    input.u32()?;
    input.opaque(MAX_AUTH_BYTES)?;

    let mut reply = Encoder::default();
    reply.u32(xid);
    reply.u32(1); // REPLY
    if rpc_version != 2 {
        reply.u32(1); // MSG_DENIED
        reply.u32(0); // RPC_MISMATCH
        reply.u32(2);
        reply.u32(2);
    } else if flavor != AUTH_NONE && flavor != AUTH_SYS {
        reply.u32(1); // MSG_DENIED
        reply.u32(1); // AUTH_ERROR
        reply.u32(1); // AUTH_BADCRED
    } else {
        let mut body = Encoder::default();
        let result = dispatch(
            Call {
                program,
                version,
                procedure,
                args: input,
            },
            &mut body,
        );
        reply.u32(0); // MSG_ACCEPTED
        reply.u32(AUTH_NONE);
        reply.u32(0);
        match result {
            Accept::Success => {
                reply.u32(0);
                reply.data.extend_from_slice(&body.data);
            }
            Accept::ProgramUnavailable => reply.u32(1),
            Accept::ProgramMismatch { low, high } => {
                reply.u32(2);
                reply.u32(low);
                reply.u32(high);
            }
            Accept::ProcedureUnavailable => reply.u32(3),
            Accept::GarbageArguments => reply.u32(4),
            Accept::SystemError => reply.u32(5),
        }
    }
    Ok(reply.data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(rpc_version: u32, flavor: u32) -> Vec<u8> {
        let mut data = Encoder::default();
        for n in [42, 0, rpc_version, 100003, 3, 1, flavor, 0, 0, 0] {
            data.u32(n);
        }
        data.data
    }

    #[test]
    fn accepted_and_denied_replies() {
        let response = answer(&call(2, AUTH_SYS), |request, body| {
            assert_eq!(
                (request.program, request.version, request.procedure),
                (100003, 3, 1)
            );
            body.u32(99);
            Accept::Success
        })
        .unwrap();
        let mut d = Decoder::new(&response);
        for n in [42, 1, 0, 0, 0, 0, 99] {
            assert_eq!(d.u32().unwrap(), n);
        }
        let denied = answer(&call(3, AUTH_NONE), |_, _| panic!("must not dispatch")).unwrap();
        let mut d = Decoder::new(&denied);
        for n in [42, 1, 1, 0, 2, 2] {
            assert_eq!(d.u32().unwrap(), n);
        }
        let denied = answer(&call(2, 7), |_, _| panic!("must not dispatch")).unwrap();
        let mut d = Decoder::new(&denied);
        for n in [42, 1, 1, 1, 1] {
            assert_eq!(d.u32().unwrap(), n);
        }
    }
}

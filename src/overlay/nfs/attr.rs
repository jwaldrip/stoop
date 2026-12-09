//! NFSv3 attribute and weak-cache-consistency encodings.

use crate::overlay::{Attr, Kind, SetAttr};
use std::io;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::xdr::{Decoder, Encoder};

pub(super) fn encode(out: &mut Encoder, node_id: u64, attr: &Attr) {
    out.u32(match attr.kind {
        Kind::File => 1,
        Kind::Dir => 2,
        Kind::BlockDev => 3,
        Kind::CharDev => 4,
        Kind::Symlink => 5,
        Kind::Socket => 6,
        Kind::Fifo => 7,
    });
    for n in [attr.mode, attr.nlink, attr.uid, attr.gid] {
        out.u32(n);
    }
    out.u64(attr.size);
    out.u64(attr.used);
    out.u32(attr.rdev.0);
    out.u32(attr.rdev.1);
    out.u64(0);
    out.u64(node_id);
    time(out, attr.atime);
    time(out, attr.mtime);
    time(out, attr.ctime);
}

pub(super) fn time(out: &mut Encoder, value: SystemTime) {
    let duration = value.duration_since(UNIX_EPOCH).unwrap_or_default();
    out.u32(duration.as_secs().min(u64::from(u32::MAX)) as u32);
    out.u32(duration.subsec_nanos());
}

pub(super) fn post(out: &mut Encoder, attr: Option<(u64, &Attr)>) {
    out.boolean(attr.is_some());
    if let Some((node, attr)) = attr {
        encode(out, node, attr);
    }
}

pub(super) fn wcc(out: &mut Encoder, before: Option<&Attr>, after: Option<(u64, &Attr)>) {
    out.boolean(before.is_some());
    if let Some(attr) = before {
        out.u64(attr.size);
        time(out, attr.mtime);
        time(out, attr.ctime);
    }
    post(out, after);
}

pub(super) fn decode_set(input: &mut Decoder<'_>) -> io::Result<SetAttr> {
    fn number(input: &mut Decoder<'_>) -> io::Result<Option<u32>> {
        if input.boolean()? {
            Ok(Some(input.u32()?))
        } else {
            Ok(None)
        }
    }
    fn timestamp(input: &mut Decoder<'_>) -> io::Result<Option<SystemTime>> {
        match input.u32()? {
            0 => Ok(None),
            1 => Ok(Some(SystemTime::now())),
            2 => {
                let seconds = input.u32()?;
                let nanos = input.u32()?;
                if nanos >= 1_000_000_000 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid NFS timestamp",
                    ));
                }
                Ok(Some(UNIX_EPOCH + Duration::new(u64::from(seconds), nanos)))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid NFS time mode",
            )),
        }
    }
    let mode = number(input)?;
    let uid = number(input)?;
    let gid = number(input)?;
    let size = if input.boolean()? {
        Some(input.u64()?)
    } else {
        None
    };
    Ok(SetAttr {
        mode,
        uid,
        gid,
        size,
        atime: timestamp(input)?,
        mtime: timestamp(input)?,
    })
}

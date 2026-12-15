//! Object-level NFSv3 operations.

use crate::overlay::{Host, Node};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::time::{Duration, UNIX_EPOCH};

use super::attr;
use super::protocol::{post, status, State};
use super::xdr::{Decoder, Encoder};

impl State {
    pub(super) fn file_op(
        &self,
        proc: u32,
        node: Option<Node>,
        input: &mut Decoder<'_>,
        out: &mut Encoder,
    ) -> io::Result<()> {
        match proc {
            2 => {
                let set = attr::decode_set(input)?;
                let guard = if input.boolean()? {
                    Some((input.u32()?, input.u32()?))
                } else {
                    None
                };
                let before = node.and_then(|n| self.host.getattr(n).ok());
                let result = match (node, before.as_ref()) {
                    (Some(n), Some(a)) => {
                        let valid = guard.is_none_or(|(sec, nanos)| {
                            a.ctime
                                == UNIX_EPOCH
                                    + Duration::new(u64::from(sec), nanos.min(999_999_999))
                        });
                        if valid {
                            self.host.setattr(n, &set).map_err(|e| status(&e))
                        } else {
                            Err(10002)
                        }
                    }
                    (Some(n), None) => self
                        .host
                        .getattr(n)
                        .and_then(|_| self.host.setattr(n, &set))
                        .map_err(|e| status(&e)),
                    (None, _) => Err(10001),
                };
                match result {
                    Ok(after) => {
                        out.u32(0);
                        attr::wcc(out, before.as_ref(), node.map(|n| (n.0, &after)));
                    }
                    Err(code) => {
                        out.u32(code);
                        attr::wcc(out, before.as_ref(), None);
                    }
                }
            }
            4 => {
                let requested = input.u32()?;
                match node.map(|n| (n, self.host.getattr(n))) {
                    Some((n, Ok(a))) => {
                        out.u32(0);
                        post(out, Some(n), Some(&a));
                        let granted = requested & access_rights(&a);
                        // NFSv3 sends ACCESS rather than OPEN. ACCESS3_READ
                        // can precede a read the client answers from i_size.
                        if a.kind == crate::overlay::Kind::File && granted & 1 != 0 {
                            self.host.note_read_access(n);
                        }
                        out.u32(granted);
                    }
                    Some((_, Err(e))) => {
                        out.u32(status(&e));
                        post(out, None, None);
                    }
                    None => {
                        out.u32(10001);
                        post(out, None, None);
                    }
                }
            }
            5 => {
                let result = node.map(|n| self.host.readlink(n));
                match result {
                    Some(Ok(link)) => {
                        out.u32(0);
                        let a = node.and_then(|n| self.host.getattr(n).ok());
                        post(out, node, a.as_ref());
                        out.opaque(link.as_os_str().as_bytes())?;
                    }
                    Some(Err(e)) => {
                        out.u32(status(&e));
                        post(out, None, None);
                    }
                    None => {
                        out.u32(10001);
                        post(out, None, None);
                    }
                }
            }
            6 => {
                let offset = input.u64()?;
                let count = input.u32()?.min(1_048_576) as usize;
                let mut bytes = vec![0; count];
                match node.map(|n| self.host.read(n, offset, &mut bytes)) {
                    Some(Ok((len, eof))) if len <= count => {
                        out.u32(0);
                        let a = node.and_then(|n| self.host.getattr(n).ok());
                        post(out, node, a.as_ref());
                        out.u32(len as u32);
                        out.boolean(eof);
                        out.opaque(&bytes[..len])?;
                    }
                    Some(Ok(_)) => {
                        out.u32(5);
                        post(out, None, None);
                    }
                    Some(Err(e)) => {
                        out.u32(status(&e));
                        post(out, None, None);
                    }
                    None => {
                        out.u32(10001);
                        post(out, None, None);
                    }
                }
            }
            // FILE_SYNC means the bytes are visible to later host reads, not fsynced.
            // A machine crash loses this run; no COMMIT or crash recovery is needed.
            7 => {
                let offset = input.u64()?;
                let count = input.u32()? as usize;
                let stable = input.u32()?;
                let data = input.opaque(1_048_576)?;
                let before = node.and_then(|n| self.host.getattr(n).ok());
                let result = if count != data.len() || stable > 2 {
                    Err(22)
                } else {
                    node.map_or(Err(10001), |n| {
                        self.host.write(n, offset, data).map_err(|e| status(&e))
                    })
                };
                match result {
                    Ok(after) => {
                        out.u32(0);
                        attr::wcc(out, before.as_ref(), node.map(|n| (n.0, &after)));
                        out.u32(count as u32);
                        out.u32(2);
                        out.u64(self.generation);
                    }
                    Err(code) => {
                        out.u32(code);
                        attr::wcc(out, before.as_ref(), None);
                    }
                }
            }
            21 => {
                input.u64()?;
                input.u32()?;
                let before = node.and_then(|n| self.host.getattr(n).ok());
                match node.map(|n| self.host.getattr(n)) {
                    Some(Ok(after)) => {
                        out.u32(0);
                        attr::wcc(out, before.as_ref(), node.map(|n| (n.0, &after)));
                        out.u64(self.generation);
                    }
                    Some(Err(e)) => {
                        out.u32(status(&e));
                        attr::wcc(out, before.as_ref(), None);
                    }
                    None => {
                        out.u32(10001);
                        attr::wcc(out, None, None);
                    }
                }
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid file operation",
                ))
            }
        }
        Ok(())
    }
}

fn access_rights(attr: &crate::overlay::Attr) -> u32 {
    use crate::overlay::Kind;
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    let permissions = if uid == 0 {
        if attr.kind == Kind::Dir || attr.mode & 0o111 != 0 {
            7
        } else {
            6
        }
    } else if uid == attr.uid {
        (attr.mode >> 6) & 7
    } else {
        let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
        let mut groups = vec![0; count.max(0) as usize];
        let n = if count > 0 {
            unsafe { libc::getgroups(count, groups.as_mut_ptr()) }
        } else {
            0
        };
        if gid == attr.gid || (n > 0 && groups[..n as usize].contains(&attr.gid)) {
            (attr.mode >> 3) & 7
        } else {
            attr.mode & 7
        }
    };
    let mut rights = if permissions & 4 != 0 { 1 } else { 0 };
    if attr.kind == Kind::Dir {
        if permissions & 1 != 0 {
            rights |= 2;
            if permissions & 2 != 0 {
                rights |= 4 | 8 | 16;
            }
        }
    } else {
        if permissions & 2 != 0 {
            rights |= 4 | 8;
        }
        if attr.kind == Kind::File && permissions & 1 != 0 {
            rights |= 32;
        }
    }
    rights
}

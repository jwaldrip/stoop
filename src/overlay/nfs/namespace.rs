//! NFSv3 namespace operations.

use crate::overlay::{Host, NewKind, Node, SetAttr};
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};

use super::attr;
use super::protocol::{post, status, State};
use super::xdr::{Decoder, Encoder};

fn name(input: &mut Decoder<'_>) -> io::Result<OsString> {
    Ok(OsString::from_vec(input.opaque(4096)?.to_vec()))
}

fn valid(name: &OsStr) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes != b"."
        && bytes != b".."
        && !bytes.contains(&b'/')
        && !bytes.contains(&0)
}

impl State {
    pub(super) fn namespace_op(
        &self,
        proc: u32,
        node: Option<Node>,
        input: &mut Decoder<'_>,
        out: &mut Encoder,
    ) -> io::Result<()> {
        let mut verifiers = self
            .create_verifiers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match proc {
            3 => {
                let name = name(input)?;
                let result = if name.as_bytes().contains(&0) || name.as_bytes().contains(&b'/') {
                    Err(22)
                } else {
                    node.map_or(Err(10001), |n| {
                        self.host.lookup(n, &name).map_err(|e| status(&e))
                    })
                };
                match result {
                    Ok((child, a)) => {
                        out.u32(0);
                        self.handle(out, child)?;
                        post(out, Some(child), Some(&a));
                        let dir = node.and_then(|n| self.host.getattr(n).ok());
                        post(out, node, dir.as_ref());
                    }
                    Err(code) => {
                        out.u32(code);
                        let dir = node.and_then(|n| self.host.getattr(n).ok());
                        post(out, node, dir.as_ref());
                    }
                }
            }
            8..=11 => {
                let name = name(input)?;
                let mut create_mode = 1;
                let mut verifier = None;
                let mut set = SetAttr::default();
                let kind = match proc {
                    8 => {
                        create_mode = input.u32()?;
                        match create_mode {
                            0 | 1 => set = attr::decode_set(input)?,
                            2 => {
                                verifier = Some(input.fixed(8)?.try_into().unwrap());
                            }
                            _ => {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "invalid create mode",
                                ))
                            }
                        }
                        NewKind::File {
                            mode: set.mode.unwrap_or(0o666),
                        }
                    }
                    9 => {
                        set = attr::decode_set(input)?;
                        NewKind::Dir {
                            mode: set.mode.unwrap_or(0o755),
                        }
                    }
                    10 => {
                        set = attr::decode_set(input)?;
                        NewKind::Symlink {
                            target: OsString::from_vec(input.opaque(4096)?.to_vec()),
                        }
                    }
                    11 => {
                        let kind = input.u32()?;
                        set = attr::decode_set(input)?;
                        match kind {
                            6 => NewKind::Socket {
                                mode: set.mode.unwrap_or(0o666),
                            },
                            7 => NewKind::Fifo {
                                mode: set.mode.unwrap_or(0o666),
                            },
                            3 | 4 => {
                                input.u32()?;
                                input.u32()?;
                                out.u32(13);
                                attr::wcc(out, None, None);
                                return Ok(());
                            }
                            _ => {
                                out.u32(10007);
                                attr::wcc(out, None, None);
                                return Ok(());
                            }
                        }
                    }
                    _ => unreachable!(),
                };
                let before = node.and_then(|n| self.host.getattr(n).ok());
                let result = if !valid(&name) {
                    Err(22)
                } else {
                    node.map_or(Err(10001), |n| {
                        let created = if proc == 8 && create_mode == 0 {
                            match self.host.create(n, &name, kind.clone(), true) {
                                Ok(created) => Ok((created, true)),
                                Err(error) if status(&error) == 17 => self
                                    .host
                                    .create(n, &name, kind, false)
                                    .map(|created| (created, false)),
                                Err(error) => Err(error),
                            }
                        } else {
                            self.host
                                .create(n, &name, kind, create_mode != 0)
                                .map(|created| (created, true))
                        };
                        match created {
                            Ok(created) => Ok(created),
                            Err(error) if status(&error) == 17 => {
                                match self.host.lookup(n, &name) {
                                    Ok(existing)
                                        if verifier.is_some_and(|v| {
                                            verifiers.get(&existing.0) == Some(&v)
                                        }) =>
                                    {
                                        Ok((existing, false))
                                    }
                                    Err(missing) if missing.kind() == io::ErrorKind::NotFound => {
                                        Err(22)
                                    }
                                    _ => Err(17),
                                }
                            }
                            Err(error) => Err(status(&error)),
                        }
                    })
                };
                match result {
                    Ok(((child, mut a), created)) => {
                        if let Some(verifier) = verifier {
                            if verifiers.len() >= 1024 {
                                verifiers.clear();
                            }
                            verifiers.insert(child, verifier);
                        }
                        let set = if proc == 8 && create_mode == 0 && !created {
                            SetAttr {
                                size: set.size,
                                ..SetAttr::default()
                            }
                        } else {
                            set
                        };
                        if set.size.is_some()
                            || set.uid.is_some()
                            || set.gid.is_some()
                            || set.atime.is_some()
                            || set.mtime.is_some()
                        {
                            match self.host.setattr(child, &set) {
                                Ok(updated) => a = updated,
                                Err(error) => {
                                    out.u32(status(&error));
                                    attr::wcc(out, before.as_ref(), None);
                                    return Ok(());
                                }
                            }
                        }
                        out.u32(0);
                        out.boolean(true);
                        self.handle(out, child)?;
                        post(out, Some(child), Some(&a));
                        let after = node.and_then(|n| self.host.getattr(n).ok());
                        attr::wcc(
                            out,
                            before.as_ref(),
                            node.zip(after.as_ref()).map(|(n, a)| (n.0, a)),
                        );
                    }
                    Err(code) => {
                        out.u32(code);
                        let after = node.and_then(|n| self.host.getattr(n).ok());
                        attr::wcc(
                            out,
                            before.as_ref(),
                            node.zip(after.as_ref()).map(|(n, a)| (n.0, a)),
                        );
                    }
                }
            }
            12 | 13 => {
                let name = name(input)?;
                let before = node.and_then(|n| self.host.getattr(n).ok());
                let result = if !valid(&name) {
                    Err(22)
                } else {
                    node.map_or(Err(10001), |n| {
                        self.host
                            .remove(n, &name, proc == 13)
                            .map_err(|e| status(&e))
                    })
                };
                out.u32(result.err().unwrap_or(0));
                let after = node.and_then(|n| self.host.getattr(n).ok());
                attr::wcc(
                    out,
                    before.as_ref(),
                    node.zip(after.as_ref()).map(|(n, a)| (n.0, a)),
                );
            }
            14 => {
                let from = name(input)?;
                let to_dir = self.node(input)?;
                let to = name(input)?;
                let from_before = node.and_then(|n| self.host.getattr(n).ok());
                let to_before = to_dir.and_then(|n| self.host.getattr(n).ok());
                let result = if !valid(&from) || !valid(&to) {
                    Err(22)
                } else {
                    match (node, to_dir) {
                        (Some(f), Some(t)) => {
                            self.host.rename(f, &from, t, &to).map_err(|e| status(&e))
                        }
                        _ => Err(10001),
                    }
                };
                out.u32(result.err().unwrap_or(0));
                let from_after = node.and_then(|n| self.host.getattr(n).ok());
                let to_after = to_dir.and_then(|n| self.host.getattr(n).ok());
                attr::wcc(
                    out,
                    from_before.as_ref(),
                    node.zip(from_after.as_ref()).map(|(n, a)| (n.0, a)),
                );
                attr::wcc(
                    out,
                    to_before.as_ref(),
                    to_dir.zip(to_after.as_ref()).map(|(n, a)| (n.0, a)),
                );
            }
            15 => {
                let dir = self.node(input)?;
                let name = name(input)?;
                let before = dir.and_then(|n| self.host.getattr(n).ok());
                let result = if !valid(&name) {
                    Err(22)
                } else {
                    match (node, dir) {
                        (Some(n), Some(d)) => self.host.link(n, d, &name).map_err(|e| status(&e)),
                        _ => Err(10001),
                    }
                };
                out.u32(result.as_ref().err().copied().unwrap_or(0));
                post(out, node, result.as_ref().ok());
                let after = dir.and_then(|n| self.host.getattr(n).ok());
                attr::wcc(
                    out,
                    before.as_ref(),
                    dir.zip(after.as_ref()).map(|(n, a)| (n.0, a)),
                );
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid namespace operation",
                ))
            }
        }
        Ok(())
    }
}

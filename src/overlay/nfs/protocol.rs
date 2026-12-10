//! NFSv3 and MOUNT request dispatch.

use crate::overlay::{Attr, Host, Node};
use ring::rand::{SecureRandom, SystemRandom};
use std::io;
use std::sync::Arc;

use super::attr;
use super::handle;
use super::rpc::{Accept, Call};
use super::xdr::{Decoder, Encoder};

pub(super) struct State {
    pub(super) host: Arc<super::virtual_host::VirtualHost>,
    pub(super) secret: String,
    pub(super) generation: u64,
    pub(super) directories: super::directory::Directories,
    pub(super) create_verifiers: std::sync::Mutex<std::collections::HashMap<Node, [u8; 8]>>,
}

impl State {
    pub(super) fn new(
        host: Arc<super::virtual_host::VirtualHost>,
        secret: String,
    ) -> io::Result<Self> {
        let mut generation = [0; 8];
        SystemRandom::new()
            .fill(&mut generation)
            .map_err(|_| io::Error::other("random source unavailable"))?;
        Ok(Self {
            host,
            secret,
            directories: super::directory::Directories::default(),
            create_verifiers: std::sync::Mutex::new(std::collections::HashMap::new()),
            generation: u64::from_be_bytes(generation),
        })
    }

    pub(super) fn dispatch(&self, mut call: Call<'_>, out: &mut Encoder) -> Accept {
        #[cfg(target_os = "macos")]
        super::set_probe_procedure(if call.program == 100003 {
            call.procedure
        } else {
            u32::MAX
        });
        match call.program {
            100003 | 100005 if call.version != 3 => Accept::ProgramMismatch { low: 3, high: 3 },
            100005 => self
                .mount(call.procedure, &mut call.args, out)
                .unwrap_or(Accept::GarbageArguments),
            100003 => self
                .nfs(call.procedure, &mut call.args, out)
                .unwrap_or(Accept::GarbageArguments),
            _ => Accept::ProgramUnavailable,
        }
    }

    fn mount(
        &self,
        procedure: u32,
        input: &mut Decoder<'_>,
        out: &mut Encoder,
    ) -> io::Result<Accept> {
        match procedure {
            0 | 4 => (),
            1 => {
                let path = input.opaque(1024)?;
                if let Some(index) = path
                    .strip_prefix(self.secret.as_bytes())
                    .and_then(|suffix| suffix.strip_prefix(b"/"))
                {
                    let export = std::str::from_utf8(index)
                        .ok()
                        .filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
                        .and_then(|s| s.parse::<u32>().ok())
                        .filter(|index| *index < self.host.export_count());
                    if let Some(export) = export {
                        out.u32(0);
                        self.handle(out, self.host.root(export))?;
                        out.u32(1);
                        out.u32(0);
                    } else {
                        out.u32(2);
                    }
                } else {
                    out.u32(13);
                }
            }
            2 => out.boolean(false),
            3 => {
                input.opaque(1024)?;
            }
            5 => out.boolean(false),
            _ => return Ok(Accept::ProcedureUnavailable),
        }
        Ok(Accept::Success)
    }

    pub(super) fn handle(&self, out: &mut Encoder, node: Node) -> io::Result<()> {
        out.opaque(&handle::encode(
            node,
            self.generation,
            self.host.export(node)?,
        ))
    }

    pub(super) fn node(&self, input: &mut Decoder<'_>) -> io::Result<Option<Node>> {
        Ok(
            handle::decode(input.opaque(64)?, self.generation).and_then(|(node, export)| {
                (export < self.host.export_count() && self.host.export(node).ok() == Some(export))
                    .then_some(node)
            }),
        )
    }

    fn nfs(
        &self,
        procedure: u32,
        input: &mut Decoder<'_>,
        out: &mut Encoder,
    ) -> io::Result<Accept> {
        if procedure == 0 {
            return Ok(Accept::Success);
        }
        if procedure > 21 {
            return Ok(Accept::ProcedureUnavailable);
        }
        let node = self.node(input)?;
        match procedure {
            1 => match node.map(|node| (node, self.host.getattr(node))) {
                Some((node, Ok(a))) => {
                    out.u32(0);
                    attr::encode(out, node.0, &a);
                }
                Some((_, Err(error))) => out.u32(status(&error)),
                None => out.u32(10001),
            },
            _ => return self.nfs_other(procedure, node, input, out),
        }
        Ok(Accept::Success)
    }
}
pub(super) fn status(error: &io::Error) -> u32 {
    match error.raw_os_error() {
        Some(code) if code == libc::EPERM => 1,
        Some(code) if code == libc::ENOENT => 2,
        Some(code) if code == libc::ENXIO => 6,
        Some(code) if code == libc::EACCES => 13,
        Some(code) if code == libc::EEXIST => 17,
        Some(code) if code == libc::EXDEV => 18,
        Some(code) if code == libc::ENOTDIR => 20,
        Some(code) if code == libc::EISDIR => 21,
        Some(code) if code == libc::EINVAL => 22,
        Some(code) if code == libc::EFBIG => 27,
        Some(code) if code == libc::ENOSPC => 28,
        Some(code) if code == libc::EROFS => 30,
        Some(code) if code == libc::EMLINK => 31,
        Some(code) if code == libc::ENAMETOOLONG => 63,
        Some(code) if code == libc::ENOTEMPTY => 66,
        Some(code) if code == libc::EDQUOT => 69,
        Some(code) if code == libc::ESTALE => 70,
        Some(code) if code == libc::ENOTSUP => 10004,
        None if error.kind() == io::ErrorKind::NotFound => 2,
        None if error.kind() == io::ErrorKind::PermissionDenied => 13,
        None if error.kind() == io::ErrorKind::AlreadyExists => 17,
        None if error.kind() == io::ErrorKind::Unsupported => 10004,
        _ => 5,
    }
}

pub(super) fn post(out: &mut Encoder, node: Option<Node>, attr: Option<&Attr>) {
    attr::post(out, node.zip(attr).map(|(node, attr)| (node.0, attr)));
}

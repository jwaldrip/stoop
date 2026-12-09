//! Dispatch for NFSv3 operations and paged directory snapshots.

use crate::overlay::{Host, Node};
use std::io;
use std::os::unix::ffi::OsStrExt;

use super::protocol::{post, status, State};
use super::rpc::Accept;
use super::xdr::{Decoder, Encoder};

impl State {
    pub(super) fn nfs_other(
        &self,
        proc: u32,
        node: Option<Node>,
        input: &mut Decoder<'_>,
        out: &mut Encoder,
    ) -> io::Result<Accept> {
        // Probe branch only: STOOP_NFS_TRACE prints each procedure and the status it replied with.
        let start = out.data.len();
        let traced = std::env::var_os("STOOP_NFS_TRACE").is_some();
        let result = self.nfs_traced(proc, node, input, out);
        if traced {
            let status = out
                .data
                .get(start..start + 4)
                .map(|bytes| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
            eprintln!(
                "NFS proc={proc} node={:?} status={status:?} ok={}",
                node.map(|node| node.0),
                result.is_ok()
            );
        }
        result
    }

    fn nfs_traced(
        &self,
        proc: u32,
        node: Option<Node>,
        input: &mut Decoder<'_>,
        out: &mut Encoder,
    ) -> io::Result<Accept> {
        match proc {
            2 | 4..=7 | 21 => self.file_op(proc, node, input, out)?,
            3 | 8..=15 => self.namespace_op(proc, node, input, out)?,
            16 => self.readdir(node, input, out)?,
            17 => {
                out.u32(10004);
                post(out, None, None);
            }
            18..=20 => self.fs_op(proc, node, out),
            _ => return Ok(Accept::ProcedureUnavailable),
        }
        Ok(Accept::Success)
    }

    fn readdir(
        &self,
        node: Option<Node>,
        input: &mut Decoder<'_>,
        out: &mut Encoder,
    ) -> io::Result<()> {
        let cookie = input.u64()?;
        let verifier = input.u64()?;
        let count = input.u32()? as usize;
        let Some(node) = node else {
            out.u32(10001);
            post(out, None, None);
            return Ok(());
        };
        let attr = match self.host.getattr(node) {
            Ok(attr) => attr,
            Err(e) => {
                out.u32(status(&e));
                post(out, None, None);
                return Ok(());
            }
        };
        let (verifier, listing) = if cookie == 0 {
            let listing = match self.host.list(node, false) {
                Ok(listing) => listing,
                Err(e) => {
                    out.u32(status(&e));
                    post(out, Some(node), Some(&attr));
                    return Ok(());
                }
            };
            let verifier = self.directories.insert(node, listing.clone());
            (verifier, listing)
        } else if let Some(listing) = self.directories.get(node, verifier) {
            (verifier, listing)
        } else {
            out.u32(10003);
            post(out, Some(node), Some(&attr));
            return Ok(());
        };
        let start = usize::try_from(cookie).unwrap_or(usize::MAX);
        let total = listing.entries.len() + 2;
        if start > total {
            out.u32(10003);
            post(out, Some(node), Some(&attr));
            return Ok(());
        }
        // Reserve the verifier and both terminating booleans in the client's reply budget.
        let mut entries = Encoder::default();
        let mut index = start;
        while index < total {
            let (name, id) = if index == 0 {
                (&b"."[..], node.0)
            } else if index == 1 {
                let parent = self
                    .host
                    .lookup(node, std::ffi::OsStr::new(".."))
                    .map(|(n, _)| n.0)
                    .unwrap_or(node.0);
                (&b".."[..], parent)
            } else {
                let entry = &listing.entries[index - 2];
                (entry.name.as_os_str().as_bytes(), entry.node.0)
            };
            let size = 24 + name.len() + (4 - name.len() % 4) % 4;
            if entries.data.len().saturating_add(size).saturating_add(16) > count {
                break;
            }
            entries.boolean(true);
            entries.u64(id);
            entries.opaque(name)?;
            entries.u64((index + 1) as u64);
            index += 1;
        }
        if index == start && index < total {
            out.u32(10005);
            post(out, Some(node), Some(&attr));
            return Ok(());
        }
        out.u32(0);
        post(out, Some(node), Some(&attr));
        out.u64(verifier);
        out.data.extend_from_slice(&entries.data);
        out.boolean(false);
        out.boolean(index == total);
        Ok(())
    }

    fn fs_op(&self, proc: u32, node: Option<Node>, out: &mut Encoder) {
        let Some(node) = node else {
            out.u32(10001);
            post(out, None, None);
            return;
        };
        let attr = match self.host.getattr(node) {
            Ok(a) => a,
            Err(e) => {
                out.u32(status(&e));
                post(out, None, None);
                return;
            }
        };
        if proc == 18 {
            match self.host.statfs() {
                Ok(fs) => {
                    out.u32(0);
                    post(out, Some(node), Some(&attr));
                    for n in [
                        fs.total_bytes,
                        fs.free_bytes,
                        fs.avail_bytes,
                        fs.total_files,
                        fs.free_files,
                        fs.free_files,
                    ] {
                        out.u64(n);
                    }
                    out.u32(0);
                }
                Err(e) => {
                    out.u32(status(&e));
                    post(out, Some(node), Some(&attr));
                }
            }
        } else if proc == 19 {
            out.u32(0);
            post(out, Some(node), Some(&attr));
            for n in [
                1_048_576, 1_048_576, 4096, 1_048_576, 1_048_576, 4096, 1_048_576,
            ] {
                out.u32(n);
            }
            out.u64(i64::MAX as u64);
            out.u32(0);
            out.u32(1);
            out.u32(0x1b);
        } else {
            out.u32(0);
            post(out, Some(node), Some(&attr));
            out.u32(32_000);
            out.u32(255);
            out.boolean(true);
            out.boolean(false);
            out.boolean(false);
            out.boolean(true);
        }
    }
}

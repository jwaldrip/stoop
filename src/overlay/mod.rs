//! The overlay observer contract.
//!
//! `stoop run` can serve the files a command reads from an in-process filesystem and record every
//! access, instead of tracing the command's system calls. One [`Host`] implementation per OS family
//! reads and writes the real files and records what the command touched. A protocol server (NFSv3
//! on Unix, SMB 2.1 on Windows) turns the client's requests into [`Host`] calls and never records
//! anything itself, so both frontends record identically.
//!
//! The filesystem lives only for one stoop command: it starts before the command and stops after
//! it, on every exit path. There is no persistent daemon and no state outside the run.
//!
//! Soundness claim: everything the command read through the observed view was recorded. Reads
//! outside the observed roots, network traffic, time and randomness are not tracked, by contract.
//!
//! This module owns the types every slice shares. Change a signature here only in a change that
//! updates every implementation.
#![allow(dead_code)]

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

#[cfg(unix)]
pub(crate) mod confine;

/// Whether this platform can run the overlay. Mount availability is checked at launch.
pub fn available() -> bool {
    unavailable_reason().is_none()
}

/// A platform-level reason the overlay cannot start, if one is known before mounting.
pub fn unavailable_reason() -> Option<String> {
    #[cfg(windows)]
    {
        launch_windows::require_supported_build()
            .err()
            .map(|error| error.to_string())
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        None
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        Some(crate::trace::UNAVAILABLE.to_owned())
    }
}

/// A host object, stable for one run and never reused within it. On Unix it stands for a
/// (device, inode) pair, on Windows for a (volume serial, 128-bit file id) pair; the `Host`
/// implementation keeps the table that maps it to a directory-relative handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Node(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Fifo,
    Socket,
    CharDev,
    BlockDev,
}

/// Attributes as the host reports them. Times are wall-clock; `mode` carries Unix permission bits
/// only (Windows implementations derive them the way ovnfs does).
#[derive(Clone, Debug)]
pub struct Attr {
    pub kind: Kind,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub used: u64,
    pub rdev: (u32, u32),
    pub atime: SystemTime,
    pub mtime: SystemTime,
    pub ctime: SystemTime,
    pub birthtime: Option<SystemTime>,
    /// The host's own file identity, for a change-detection check at recording time.
    pub fileid: u64,
}

/// A change to attributes; absent fields are left alone.
#[derive(Clone, Debug, Default)]
pub struct SetAttr {
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub size: Option<u64>,
    pub atime: Option<SystemTime>,
    pub mtime: Option<SystemTime>,
}

/// What `create` makes. Device nodes are refused.
#[derive(Clone, Debug)]
pub enum NewKind {
    File { mode: u32 },
    Dir { mode: u32 },
    Symlink { target: OsString },
    Fifo { mode: u32 },
    Socket { mode: u32 },
}

#[derive(Clone, Debug)]
pub struct DirEntry {
    pub name: OsString,
    pub node: Node,
    pub kind: Kind,
    /// Present when the listing was asked for attributes.
    pub attr: Option<Attr>,
}

/// A whole directory snapshot, taken once. Protocol code pages it by cookie; the implementation
/// records the names it actually returned.
#[derive(Debug)]
pub struct Listing {
    pub entries: Vec<DirEntry>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Statfs {
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub avail_bytes: u64,
    pub total_files: u64,
    pub free_files: u64,
}

/// The view a command sees. Each method is one filesystem request. Implementations are
/// `Send + Sync`: protocol servers call them from several threads.
///
/// Reads and lookups record; writes save the path's prior state first and then write through to
/// the host, so a failed or killed run leaves the real checkout as the command left it, which is
/// what `Trace::priors` needs.
pub trait Host: Send + Sync {
    /// How many exports this host serves. Valid `root` arguments are `0..export_count()`;
    /// protocol servers must reject any other index before calling `root`.
    fn export_count(&self) -> u32 {
        1
    }
    /// The root of an export. Export 0 is the checkout; further exports are extra observed roots.
    /// Callers pass an index below `export_count()`.
    fn root(&self, export: u32) -> Node;
    /// The real host path of an export's root, for servers that follow symlinks themselves (SMB)
    /// and must map an absolute target that lies inside the export back into it. NFS clients
    /// resolve such targets through the mount, which sits at the same path, so NFS ignores this.
    /// `None` means the export has no meaningful host path.
    fn export_path(&self, export: u32) -> Option<PathBuf> {
        let _ = export;
        None
    }
    fn lookup(&self, dir: Node, name: &OsStr) -> io::Result<(Node, Attr)>;
    fn getattr(&self, node: Node) -> io::Result<Attr>;
    fn setattr(&self, node: Node, set: &SetAttr) -> io::Result<Attr>;
    fn readlink(&self, node: Node) -> io::Result<OsString>;
    /// The client obtained permission to read file data. A buffered client
    /// may answer an out-of-range read from attributes without calling read.
    fn note_read_access(&self, _node: Node) {}
    /// Reads up to `buf.len()` bytes at `offset`; the bool is true at end of file.
    fn read(&self, node: Node, offset: u64, buf: &mut [u8]) -> io::Result<(usize, bool)>;
    /// Synchronous and write-through: the bytes are visible to every later host read when this
    /// returns. It is not fsynced; the view lives for one stoop command, so crash durability is
    /// not a goal and protocol servers may reply with the strongest stability class.
    fn write(&self, node: Node, offset: u64, data: &[u8]) -> io::Result<Attr>;
    /// Flush completed writes to stable storage, without recording a new access.
    /// Directory nodes flush their entries; `data_only` permits omitting unrelated metadata.
    fn fsync(&self, _node: Node, _data_only: bool) -> io::Result<()> {
        Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP))
    }
    /// A FUSE client opened or created this file with these flags. The host holds the file
    /// open until the matching `release`, so a read or write after its name was replaced or
    /// unlinked still reaches the file the command opened. Protocol servers keep nothing.
    fn open(&self, _node: Node, _flags: u32) -> io::Result<()> {
        Ok(())
    }
    /// A FUSE client released a file it opened. The last release drops its descriptor.
    fn release(&self, _node: Node) {}
    /// A frontend that sends no opens sets this while it serves the host and clears it when it stops.
    /// NFSv3 is one. While it is set, a host that holds descriptors serves a by-name data request as
    /// the file's owner when the mode refuses the access, as the kernel NFS server does. FUSE sends
    /// opens and never sets it: a truncate by path on a read-only file must fail there, and the
    /// host's own open is the permission check.
    fn set_no_opens(&self, _on: bool) {}
    fn create(
        &self,
        dir: Node,
        name: &OsStr,
        kind: NewKind,
        exclusive: bool,
    ) -> io::Result<(Node, Attr)>;
    /// A FUSE client created this file and opened it for writing, with the flags of its open.
    /// The creating descriptor is the one the host keeps, so the writes that follow reach the
    /// file even when its mode forbids writing. The default creates and then opens by name, which
    /// is what protocol servers need: they keep nothing.
    fn create_open(
        &self,
        dir: Node,
        name: &OsStr,
        kind: NewKind,
        exclusive: bool,
        flags: u32,
    ) -> io::Result<(Node, Attr)> {
        let (node, attr) = self.create(dir, name, kind, exclusive)?;
        self.open(node, flags)?;
        Ok((node, attr))
    }
    fn remove(&self, dir: Node, name: &OsStr, rmdir: bool) -> io::Result<()>;
    fn rename(&self, from_dir: Node, from: &OsStr, to_dir: Node, to: &OsStr) -> io::Result<()>;
    /// Atomically rename with Linux RENAME_NOREPLACE, RENAME_EXCHANGE or RENAME_WHITEOUT flags.
    /// Hosts that do not implement flagged renames reject them without changing either path.
    fn rename_flags(
        &self,
        from_dir: Node,
        from: &OsStr,
        to_dir: Node,
        to: &OsStr,
        flags: u32,
    ) -> io::Result<()> {
        if flags == 0 {
            self.rename(from_dir, from, to_dir, to)
        } else {
            Err(io::Error::from_raw_os_error(libc::EINVAL))
        }
    }
    fn link(&self, node: Node, dir: Node, name: &OsStr) -> io::Result<Attr>;
    fn list(&self, dir: Node, with_attrs: bool) -> io::Result<Arc<Listing>>;
    fn statfs(&self) -> io::Result<Statfs>;
}

/// Where a protocol server listens.
#[derive(Clone, Debug)]
pub enum Bind {
    /// A loopback TCP port, random unless given.
    Loopback { port: Option<u16> },
    /// An explicit TCP address, for a launcher that must pick the address and port itself (a
    /// per-run 127.x.y.z address, or port 445 on Windows builds whose SMB client cannot dial
    /// another port). Port 0 means a random port.
    Address(std::net::SocketAddr),
    /// A Unix socket in a 0700 directory (macOS NFS).
    UnixSocket(PathBuf),
    /// Open FUSE device descriptors in export order. The server duplicates them; the caller
    /// retains ownership of the originals for mounting.
    #[cfg(unix)]
    Fuse {
        devices: Vec<std::os::fd::RawFd>,
        /// The only group id the mount's user namespace maps, for a mount made in one. Linux
        /// refuses write access to an inode whose group has no mapping there, however the mode
        /// reads, so the server reports this id for every other group. It still acts with the
        /// real identity, and the host enforces the real permissions.
        mapped_gid: Option<u32>,
    },
}

/// What a client needs to mount a started server.
#[derive(Clone, Debug)]
pub struct Endpoint {
    pub bind: Bind,
    /// The port actually bound, for TCP.
    pub port: Option<u16>,
    /// A per-run random value: the NFS export path to mount, or the SMB account password.
    pub secret: String,
}

/// A started protocol server. Dropping it without `shutdown` must not hang.
pub trait Running: Send {
    fn endpoint(&self) -> &Endpoint;
    /// Stops accepting requests, finishes the ones in flight and returns. Idempotent.
    fn shutdown(&mut self) -> io::Result<()>;
}

/// A protocol frontend: NFSv3 or SMB 2.1.
pub trait Server {
    fn start(host: Arc<dyn Host>, bind: Bind) -> io::Result<Box<dyn Running>>
    where
        Self: Sized;
}

#[cfg(target_os = "linux")]
pub(crate) mod fdpass;
#[cfg(any(target_os = "linux", all(test, unix)))]
pub(crate) mod fuse;
#[cfg(unix)]
pub(crate) mod host_unix;
#[cfg(windows)]
pub(crate) mod host_windows;
pub(crate) mod launch;
#[cfg(target_os = "linux")]
pub(crate) mod launch_fuse_host;
#[cfg(target_os = "linux")]
pub(crate) mod launch_linux;
#[cfg(target_os = "macos")]
pub(crate) mod launch_unix;
#[cfg(windows)]
pub(crate) mod launch_windows;
pub(crate) mod nfs;
pub(crate) mod portable;
mod recorder;
mod smb;
#[cfg(target_os = "linux")]
pub(crate) mod stop;
#[cfg(unix)]
pub(crate) mod trace_adapter;

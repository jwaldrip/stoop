use super::locks::{Element, Location, Locks};
use crate::overlay::{Attr, Host, Kind, Listing, NewKind, Node, SetAttr};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const INVALID: u32 = 0xc000000d;
const NOT_SUPPORTED: u32 = 0xc00000bb;
const NO_FILE: u32 = 0xc0000034;
const NO_MORE: u32 = 0x80000006;
const BAD_HANDLE: u32 = 0xc0000008;
const MAX_TREE_OPENS: usize = 1024;
const MAX_SNAPSHOTS: usize = 16;
const MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
const MAX_SNAPSHOT_ENTRIES: usize = 65536;
const MAX_DIRECTORY_ENTRIES: usize = 128;
const MAX_WILDCARD_WORK: usize = 2_000_000;
fn get16(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(i..i + 2)?.try_into().ok()?))
}
fn get32(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?))
}
fn get64(b: &[u8], i: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(i..i + 8)?.try_into().ok()?))
}
fn p16(b: &mut [u8], i: usize, v: u16) {
    b[i..i + 2].copy_from_slice(&v.to_le_bytes());
}
fn p32(b: &mut [u8], i: usize, v: u32) {
    b[i..i + 4].copy_from_slice(&v.to_le_bytes());
}
fn p64(b: &mut [u8], i: usize, v: u64) {
    b[i..i + 8].copy_from_slice(&v.to_le_bytes());
}
fn err(e: io::Error) -> u32 {
    match e.kind() {
        io::ErrorKind::NotFound => NO_FILE,
        io::ErrorKind::PermissionDenied => 0xc0000022,
        io::ErrorKind::AlreadyExists => 0xc0000035,
        io::ErrorKind::NotADirectory => 0xc0000103,
        io::ErrorKind::IsADirectory => 0xc00000ba,
        _ => 0xc0000001,
    }
}
fn time(t: std::time::SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| (d.as_nanos() / 100) as u64 + 116_444_736_000_000_000)
        .unwrap_or(0)
}
fn from_filetime(value: u64) -> Option<SystemTime> {
    if value == 0 || value == u64::MAX {
        return None;
    }
    let base = 116_444_736_000_000_000u64;
    if value >= base {
        UNIX_EPOCH.checked_add(Duration::from_nanos((value - base).checked_mul(100)?))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_nanos((base - value).checked_mul(100)?))
    }
}
fn attrs(a: &Attr) -> u32 {
    let kind = match a.kind {
        Kind::Dir => 0x10,
        Kind::Symlink => 0x400,
        _ => 0x80,
    };
    kind | if a.mode & 0o222 == 0 { 1 } else { 0 }
}
fn put_attrs(b: &mut [u8], a: &Attr) {
    p64(b, 0, time(a.birthtime.unwrap_or(a.ctime)));
    p64(b, 8, time(a.atime));
    p64(b, 16, time(a.mtime));
    p64(b, 24, time(a.ctime));
    p64(b, 32, a.used);
    p64(b, 40, a.size);
    p32(b, 48, attrs(a));
}
fn text(raw: &[u8]) -> Result<String, u32> {
    if !raw.len().is_multiple_of(2) {
        return Err(INVALID);
    }
    let s = String::from_utf16(
        &raw.as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect::<Vec<_>>(),
    )
    .map_err(|_| INVALID)?;
    if s.contains('\0') {
        return Err(INVALID);
    }
    Ok(s)
}
fn names(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}
fn wildcard(pattern: &str, name: &str) -> bool {
    if pattern == "*.*" {
        return true;
    }
    let p: Vec<char> = pattern.to_uppercase().chars().collect();
    let n: Vec<char> = name.to_uppercase().chars().collect();
    let last_dot = n.iter().rposition(|c| *c == '.');
    let mut next = vec![false; n.len() + 1];
    let mut current = next.clone();
    next[n.len()] = true;
    for ch in p.into_iter().rev() {
        current.fill(false);
        for i in (0..=n.len()).rev() {
            current[i] = match ch {
                '*' => next[i] || i < n.len() && current[i + 1],
                '?' => i < n.len() && next[i + 1],
                '<' => next[i] || i < n.len() && Some(i) != last_dot && current[i + 1],
                '>' => {
                    if i == n.len() || n[i] == '.' {
                        next[i]
                    } else {
                        next[i + 1]
                    }
                }
                '"' => {
                    if i == n.len() {
                        next[i]
                    } else {
                        n[i] == '.' && next[i + 1]
                    }
                }
                _ => i < n.len() && n[i] == ch && next[i + 1],
            };
        }
        std::mem::swap(&mut current, &mut next);
    }
    next[0]
}

fn response(data: &[u8]) -> Vec<u8> {
    let mut b = vec![0; 8];
    p16(&mut b, 0, 9);
    p16(&mut b, 2, 72);
    p32(&mut b, 4, data.len() as u32);
    b.extend_from_slice(data);
    b
}
#[derive(Default)]
pub(super) struct ListingBudget {
    count: usize,
    bytes: usize,
}

struct Snapshot {
    listing: Arc<Listing>,
    bytes: usize,
    budget: Arc<Mutex<ListingBudget>>,
}

impl Snapshot {
    fn new(listing: Arc<Listing>, budget: &Arc<Mutex<ListingBudget>>) -> Result<Self, u32> {
        if listing.entries.len() > MAX_SNAPSHOT_ENTRIES {
            return Err(0xc000009a);
        }
        let bytes = listing
            .entries
            .iter()
            .try_fold(
                listing
                    .entries
                    .capacity()
                    .saturating_mul(std::mem::size_of::<crate::overlay::DirEntry>()),
                |total, entry| total.checked_add(entry.name.len()),
            )
            .ok_or(0xc000009au32)?;
        let mut used = budget.lock().unwrap();
        if used.count >= MAX_SNAPSHOTS || bytes > MAX_SNAPSHOT_BYTES.saturating_sub(used.bytes) {
            return Err(0xc000009a);
        }
        used.count += 1;
        used.bytes += bytes;
        Ok(Self {
            listing,
            bytes,
            budget: Arc::clone(budget),
        })
    }
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        let mut used = self.budget.lock().unwrap();
        used.count -= 1;
        used.bytes -= self.bytes;
    }
}

struct Open {
    node: Node,
    link: u64,
    export: u32,
    parent: Node,
    name: String,
    followed_link: bool,
    reparse: bool,
    path: String,
    access: u32,
    dir: bool,
    cursor: usize,
    listing: Option<Snapshot>,
    pattern: String,
}
fn same_link(host: &dyn Host, parent: Node, name: &OsStr, expected: Node) -> bool {
    host.lookup(parent, name)
        .is_ok_and(|(node, _)| node == expected)
}

pub(super) struct Files {
    locks: Arc<Locks>,
    host: Arc<dyn Host>,
    opened: HashMap<u64, Open>,
    listing_budget: Arc<Mutex<ListingBudget>>,
}
impl Files {
    pub(super) fn new(
        locks: Arc<Locks>,
        host: Arc<dyn Host>,
        listing_budget: Arc<Mutex<ListingBudget>>,
    ) -> Self {
        Self {
            locks,
            host,
            listing_budget,
            opened: HashMap::new(),
        }
    }
    fn open(&self, b: &[u8], offset: usize) -> Result<&Open, u32> {
        let id = get64(b, offset).ok_or(INVALID)?;
        if get64(b, offset + 8) != Some(id) {
            return Err(BAD_HANDLE);
        }
        self.opened.get(&id).ok_or(BAD_HANDLE)
    }
    pub(super) fn dispatch(
        &mut self,
        command: u16,
        raw: &[u8],
        export: u32,
        host: &dyn Host,
    ) -> Result<(u32, Vec<u8>), u32> {
        let b = &raw[64..];
        let handle_offset = match command {
            6 | 7 | 10 | 11 | 14 => Some(8),
            8 | 9 | 17 => Some(16),
            16 => Some(24),
            _ => None,
        };
        if let Some(offset) = handle_offset {
            let id = get64(b, offset).ok_or(INVALID)?;
            if get64(b, offset + 8) != Some(id) {
                return Err(BAD_HANDLE);
            }
            if let Some(o) = self.opened.get_mut(&id) {
                if let Some(location) = self.locks.location(o.link) {
                    o.parent = location.parent;
                    o.name = location.name;
                    o.path = location.path;
                }
            }
        }
        if command == 16 {
            return self.query(raw, host);
        }
        match command {
            5 => self.create(raw, host, export),
            6 => {
                if b.len() < 24 || get16(b, 0) != Some(24) {
                    return Err(INVALID);
                }
                let id = get64(b, 8).ok_or(INVALID)?;
                let manager = Arc::clone(&self.locks);
                let _guard = manager.namespace.lock().unwrap();
                let opened = self.opened.remove(&id).ok_or(BAD_HANDLE)?;
                let mut failure = None;
                for pending in manager.release(id) {
                    if same_link(host, pending.parent, &pending.name, opened.node) {
                        match host.remove(pending.parent, &pending.name, pending.directory) {
                            Ok(()) => manager.emit(
                                pending.export,
                                &pending.path,
                                if pending.directory { 2 } else { 1 },
                            ),
                            Err(error) => {
                                failure.get_or_insert_with(|| err(error));
                            }
                        }
                    }
                }
                if let Some(error) = failure {
                    return Err(error);
                }
                let mut r = vec![0; 60];
                p16(&mut r, 0, 60);
                Ok(r)
            }
            7 => {
                if b.len() < 24 || get16(b, 0) != Some(24) {
                    return Err(INVALID);
                }
                self.open(b, 8)?;
                Ok(vec![4, 0, 0, 0])
            }
            8 => {
                let manager = Arc::clone(&self.locks);
                let _guard = manager.namespace.lock().unwrap();
                if b.len() < 48 || get16(b, 0) != Some(49) {
                    return Err(INVALID);
                }
                let n = get32(b, 4).ok_or(INVALID)? as usize;
                if n > 1024 * 1024 {
                    return Err(INVALID);
                }
                let off = get64(b, 8).ok_or(INVALID)?;
                let o = self.open(b, 16)?;
                if o.reparse {
                    return Err(0xc0000010);
                }
                if o.access & 1 == 0 {
                    return Err(0xc0000022);
                }
                if o.dir {
                    return Err(0xc00000ba);
                }
                if self
                    .locks
                    .conflicts(o.node, get64(b, 16).ok_or(INVALID)?, off, n as u64, false)
                {
                    return Err(0xc0000054);
                }
                let mut data = vec![0; n];
                let (count, _) = host.read(o.node, off, &mut data).map_err(err)?;
                if n > 0 && count == 0 {
                    return Err(0xc0000011);
                }
                data.truncate(count);
                let mut r = vec![0; 16];
                p16(&mut r, 0, 17);
                r[2] = 80;
                p32(&mut r, 4, count as u32);
                r.extend(data);
                Ok(r)
            }
            9 => {
                let manager = Arc::clone(&self.locks);
                let _guard = manager.namespace.lock().unwrap();
                if b.len() < 48 || get16(b, 0) != Some(49) {
                    return Err(INVALID);
                }
                let pos = get16(b, 2).ok_or(INVALID)? as usize;
                let n = get32(b, 4).ok_or(INVALID)? as usize;
                let mut off = get64(b, 8).ok_or(INVALID)?;
                let data = raw
                    .get(pos..pos.checked_add(n).ok_or(INVALID)?)
                    .ok_or(INVALID)?;
                if (n != 0 && pos < 112) || n > 1024 * 1024 {
                    return Err(INVALID);
                }
                let o = self.open(b, 16)?;
                if o.reparse {
                    return Err(0xc0000010);
                }
                if o.access & 2 == 0 && (o.access & 4 == 0 || off != u64::MAX) {
                    return Err(0xc0000022);
                }
                if off == u64::MAX {
                    off = host.getattr(o.node).map_err(err)?.size;
                }
                if o.dir {
                    return Err(0xc00000ba);
                }
                if self
                    .locks
                    .conflicts(o.node, get64(b, 16).ok_or(INVALID)?, off, n as u64, true)
                {
                    return Err(0xc0000054);
                }
                let old = host.getattr(o.node).map_err(err)?;
                let updated = host.write(o.node, off, data).map_err(err)?;
                if n != 0 {
                    self.locks.emit(
                        o.export,
                        &o.path,
                        0x10 | if old.size != updated.size { 0x8 } else { 0 },
                    );
                }
                let mut r = vec![0; 16];
                p16(&mut r, 0, 17);
                p32(&mut r, 4, n as u32);
                Ok(r)
            }
            10 => {
                let manager = Arc::clone(&self.locks);
                let _guard = manager.namespace.lock().unwrap();
                let (node, owner, elements, _) = self.lock_plan(b)?;
                self.locks.apply(node, owner, &elements)?;
                Ok(vec![4, 0, 0, 0])
            }
            11 => self.ioctl(raw, host),
            14 => self.directory(raw, host),
            17 => self.set(raw, host),
            _ => Err(NOT_SUPPORTED),
        }
        .map(|body| (0, body))
    }
    pub(super) fn lock_plan(&self, b: &[u8]) -> Result<(Node, u64, Vec<Element>, bool), u32> {
        if b.len() < 48 || get16(b, 0) != Some(48) {
            return Err(INVALID);
        }
        let count = get16(b, 2).ok_or(INVALID)? as usize;
        if count == 0 || count > 128 || count > (b.len() - 24) / 24 {
            return Err(INVALID);
        }
        let owner = get64(b, 8).ok_or(INVALID)?;
        let o = self.opened.get(&owner).ok_or(BAD_HANDLE)?;
        if o.dir {
            return Err(0xc0000010);
        }
        let mut elements = Vec::with_capacity(count);
        let mut immediate = false;
        for i in 0..count {
            let at = 24 + i * 24;
            let offset = get64(b, at).ok_or(INVALID)?;
            let length = get64(b, at + 8).ok_or(INVALID)?;
            let flags = get32(b, at + 16).ok_or(INVALID)?;
            let kind = flags & 7;
            if flags & !0x17 != 0
                || !matches!(kind, 1 | 2 | 4)
                || kind == 4 && flags & 0x10 != 0
                || offset.checked_add(length).is_none()
            {
                return Err(INVALID);
            }
            immediate |= flags & 0x10 != 0;
            elements.push(Element {
                offset,
                length,
                exclusive: kind == 2,
                unlock: kind == 4,
            });
        }
        Ok((o.node, owner, elements, immediate))
    }
    pub(super) fn notify_node(&self, b: &[u8]) -> Result<(Node, u64, u32, String, u32, bool), u32> {
        if b.len() < 32 || get16(b, 0) != Some(32) || get32(b, 4).unwrap_or(0) == 0 {
            return Err(INVALID);
        }
        let open = self.open(b, 8)?;
        if !open.dir {
            return Err(0xc0000103);
        }
        if open.access & 1 == 0 {
            return Err(0xc0000022);
        }
        let flags = get16(b, 2).ok_or(INVALID)?;
        let filter = get32(b, 24).ok_or(INVALID)?;
        if flags & !1 != 0 || filter == 0 || filter & !0xfff != 0 {
            return Err(INVALID);
        }
        Ok((
            open.node,
            get64(b, 8).ok_or(INVALID)?,
            open.export,
            open.path.clone(),
            filter,
            flags & 1 != 0,
        ))
    }
    fn create(&mut self, raw: &[u8], host: &dyn Host, export: u32) -> Result<Vec<u8>, u32> {
        let b = &raw[64..];
        if b.len() < 56 || get16(b, 0) != Some(57) {
            return Err(INVALID);
        }
        if self.opened.len() >= MAX_TREE_OPENS {
            return Err(0xc000009a);
        }
        let pos = get16(b, 44).ok_or(INVALID)? as usize;
        let len = get16(b, 46).ok_or(INVALID)? as usize;
        let path = if len == 0 {
            String::new()
        } else {
            if pos < 120 {
                return Err(INVALID);
            }
            text(
                raw.get(pos..pos.checked_add(len).ok_or(INVALID)?)
                    .ok_or(INVALID)?,
            )?
        };
        let manager = Arc::clone(&self.locks);
        let _guard = manager.namespace.lock().unwrap();
        if !manager.has_open_capacity() {
            return Err(0xc000009a);
        }
        let options = get32(b, 40).ok_or(INVALID)?;
        if options & 0x41 == 0x41 {
            return Err(INVALID);
        }
        let resolved = super::path::resolve(host, export, &path, options & 0x00200000 == 0)?;
        let parent = resolved.parent;
        let name = resolved.name.as_str();
        let disposition = get32(b, 36).ok_or(INVALID)?;
        let share = get32(b, 32).ok_or(INVALID)?;
        if share & !7 != 0 {
            return Err(INVALID);
        }
        let mut access = get32(b, 24).ok_or(INVALID)?;
        if access & (0x1000_0000 | 0x0200_0000) != 0 {
            access |= 0x001f_01ff;
        }
        if access & 0x8000_0000 != 0 {
            access |= 0x0012_0089;
        }
        if access & 0x4000_0000 != 0 {
            access |= 0x0012_0116;
        }
        if access & 0x2000_0000 != 0 {
            access |= 0x0012_00a0;
        }
        if options & 0x1000 != 0 && access & 0x10000 == 0 {
            return Err(0xc0000022);
        }
        if matches!(disposition, 0 | 4 | 5) && access & 2 == 0 {
            return Err(0xc0000022);
        }
        if disposition > 5 {
            return Err(INVALID);
        }
        let mut action = 1u32;
        let mut truncate = false;
        let (node, mut attr) = match resolved.found {
            Some((node, attr)) => {
                if disposition == 2 {
                    return Err(0xc0000035);
                }
                if matches!(disposition, 0 | 4 | 5) {
                    if attr.kind == Kind::Dir {
                        return Err(0xc00000ba);
                    }
                    truncate = true;
                    action = 3;
                }
                (node, attr)
            }
            None if matches!(disposition, 0 | 2 | 3 | 5) => {
                let kind = if options & 1 != 0 {
                    NewKind::Dir { mode: 0o777 }
                } else {
                    NewKind::File { mode: 0o666 }
                };
                action = 2;
                host.create(parent, OsStr::new(name), kind, true)
                    .map_err(err)?
            }
            None => return Err(NO_FILE),
        };
        if options & 1 != 0 && attr.kind != Kind::Dir {
            return Err(0xc0000103);
        }
        if options & 0x40 != 0 && attr.kind == Kind::Dir {
            return Err(0xc00000ba);
        }
        if name.is_empty() && options & 0x1000 != 0 {
            return Err(0xc0000121);
        }
        let id = self.locks.allocate();
        let link = manager.reserve(
            node,
            id,
            access,
            share,
            Location {
                parent,
                name: name.to_owned(),
                path: resolved.canonical.clone(),
                export: resolved.export,
                directory: attr.kind == Kind::Dir,
            },
        )?;
        if truncate {
            match host.setattr(
                node,
                &SetAttr {
                    size: Some(0),
                    ..Default::default()
                },
            ) {
                Ok(value) => attr = value,
                Err(error) => {
                    manager.release(id);
                    return Err(err(error));
                }
            }
        }
        if options & 0x1000 != 0 {
            manager.mark_delete_on_close(id);
        }
        if action == 2 {
            manager.emit(
                resolved.export,
                &resolved.canonical,
                if attr.kind == Kind::Dir { 2 } else { 1 },
            );
        }
        if truncate {
            manager.emit(resolved.export, &resolved.canonical, 0x18);
        }
        self.opened.insert(
            id,
            Open {
                node,
                link,
                export: resolved.export,
                parent,
                name: name.to_owned(),
                path: resolved.canonical,
                followed_link: resolved.followed,
                reparse: attr.kind == Kind::Symlink && options & 0x00200000 != 0,
                access,
                dir: attr.kind == Kind::Dir,
                cursor: 0,
                listing: None,
                pattern: "*".to_owned(),
            },
        );
        let mut out = vec![0; 88];
        p16(&mut out, 0, 89);
        p32(&mut out, 4, action);
        put_attrs(&mut out[8..], &attr);
        if resolved.followed {
            p32(&mut out, 56, attrs(&attr) | 0x400);
        }
        p64(&mut out, 64, id);
        p64(&mut out, 72, id);
        Ok(out)
    }
    fn ioctl(&mut self, raw: &[u8], host: &dyn Host) -> Result<Vec<u8>, u32> {
        let b = &raw[64..];
        if b.len() < 56 || get16(b, 0) != Some(57) || get32(b, 48) != Some(1) {
            return Err(INVALID);
        }
        let code = get32(b, 4).ok_or(INVALID)?;
        let id = get64(b, 8).ok_or(INVALID)?;
        let manager = Arc::clone(&self.locks);
        let _guard = manager.namespace.lock().unwrap();
        let o = self.opened.get_mut(&id).ok_or(BAD_HANDLE)?;
        if let Some(location) = manager.location(o.link) {
            o.parent = location.parent;
            o.name = location.name;
            o.path = location.path;
        }
        let max = get32(b, 44).ok_or(INVALID)? as usize;
        let data = match code {
            0x000900a8 => {
                if host.getattr(o.node).map_err(err)?.kind != Kind::Symlink {
                    return Err(0xc0000275);
                }
                let target = host.readlink(o.node).map_err(err)?;
                let relative = !std::path::Path::new(&target).is_absolute();
                let name = names(&target.to_string_lossy().replace('/', "\\"));
                let size = 12usize
                    .checked_add(name.len().checked_mul(2).ok_or(INVALID)?)
                    .ok_or(INVALID)?;
                if size > u16::MAX as usize {
                    return Err(INVALID);
                }
                let mut data = vec![0; 20];
                p32(&mut data, 0, 0xa000000c);
                p16(&mut data, 4, size as u16);
                p16(&mut data, 10, name.len() as u16);
                p16(&mut data, 12, name.len() as u16);
                p16(&mut data, 14, name.len() as u16);
                p32(&mut data, 16, u32::from(relative));
                data.extend_from_slice(&name);
                data.extend_from_slice(&name);
                data
            }
            0x000900a4 => {
                if o.access & (2 | 0x100) == 0 {
                    return Err(0xc0000022);
                }
                let offset = get32(b, 24).ok_or(INVALID)? as usize;
                let count = get32(b, 28).ok_or(INVALID)? as usize;
                if offset < 120 {
                    return Err(INVALID);
                }
                let input = raw
                    .get(offset..offset.checked_add(count).ok_or(INVALID)?)
                    .ok_or(INVALID)?;
                if input.len() < 20
                    || get32(input, 0) != Some(0xa000000c)
                    || get16(input, 4).map(usize::from) != Some(input.len() - 8)
                {
                    return Err(INVALID);
                }
                let start = 20usize
                    .checked_add(get16(input, 8).ok_or(INVALID)? as usize)
                    .ok_or(INVALID)?;
                let length = get16(input, 10).ok_or(INVALID)? as usize;
                let target = text(
                    input
                        .get(start..start.checked_add(length).ok_or(INVALID)?)
                        .ok_or(INVALID)?,
                )?
                .replace('\\', "/");
                let original = host.getattr(o.node).map_err(err)?;
                if original.kind != Kind::File || original.size != 0 {
                    return Err(0xc0000022);
                }
                if !manager.can_rebind(id, o.node) {
                    return Err(0xc0000043);
                }
                let mut nonce = [0u8; 16];
                ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce)
                    .map_err(|_| 0xc0000001u32)?;
                let suffix: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
                let staged = format!(".stoop-link-{suffix}");
                let (node, _) = host
                    .create(
                        o.parent,
                        OsStr::new(&staged),
                        NewKind::Symlink {
                            target: target.into(),
                        },
                        true,
                    )
                    .map_err(err)?;
                if !same_link(host, o.parent, OsStr::new(&o.name), o.node) {
                    let _ = host.remove(o.parent, OsStr::new(&staged), false);
                    return Err(NO_FILE);
                }
                if let Err(error) =
                    host.rename(o.parent, OsStr::new(&staged), o.parent, OsStr::new(&o.name))
                {
                    let _ = host.remove(o.parent, OsStr::new(&staged), false);
                    return Err(err(error));
                }
                manager.rebind(id, node);
                o.node = node;
                o.reparse = true;
                manager.emit(o.export, &o.path, 0x4);
                Vec::new()
            }
            _ => return Err(NOT_SUPPORTED),
        };
        if data.len() > max {
            return Err(0xc0000023);
        }
        let mut out = vec![0; 48];
        p16(&mut out, 0, 49);
        p32(&mut out, 4, code);
        p64(&mut out, 8, id);
        p64(&mut out, 16, id);
        p32(&mut out, 32, 112);
        p32(&mut out, 36, data.len() as u32);
        out.extend(data);
        Ok(out)
    }
    fn directory(&mut self, raw: &[u8], host: &dyn Host) -> Result<Vec<u8>, u32> {
        let b = &raw[64..];
        if b.len() < 32 || get16(b, 0) != Some(33) {
            return Err(INVALID);
        }
        let class = b[2];
        if !matches!(class, 1 | 2 | 3 | 12 | 37 | 38 | 60 | 80) {
            return Err(0xc0000003);
        }
        let id = get64(b, 8).ok_or(INVALID)?;
        let o = self.opened.get_mut(&id).ok_or(BAD_HANDLE)?;
        if !o.dir {
            return Err(0xc0000103);
        }
        if o.access & 1 == 0 {
            return Err(0xc0000022);
        }
        let length = get16(b, 26).ok_or(INVALID)? as usize;
        if length > 510 {
            return Err(INVALID);
        }
        if length > 0 && (o.listing.is_none() || b[3] & 0x10 != 0) {
            let start = get16(b, 24).ok_or(INVALID)? as usize;
            if start < 96 {
                return Err(INVALID);
            }
            let pattern = text(
                raw.get(start..start.checked_add(length).ok_or(INVALID)?)
                    .ok_or(INVALID)?,
            )?;
            if pattern.contains(['/', '\\', ':']) {
                return Err(INVALID);
            }
            o.pattern = pattern;
        }
        if o.listing.is_none() {
            {
                let used = self.listing_budget.lock().unwrap();
                if used.count >= MAX_SNAPSHOTS || used.bytes >= MAX_SNAPSHOT_BYTES {
                    return Err(0xc000009a);
                }
            }
            let listing = host.list(o.node, true).map_err(err)?;
            o.listing = Some(Snapshot::new(listing, &self.listing_budget)?);
        }
        if b[3] & 0x11 != 0 {
            o.cursor = 0;
        }
        let limit = (get32(b, 28).ok_or(INVALID)? as usize).min(65536);
        let list = &o.listing.as_ref().unwrap().listing;
        let mut data = Vec::new();
        let mut prev = None;
        let mut emitted = 0usize;
        let mut work = 0usize;
        while o.cursor < list.entries.len() {
            let e = &list.entries[o.cursor];
            let entry_work = o.pattern.len().saturating_mul(e.name.len().max(1));
            if entry_work > MAX_WILDCARD_WORK.saturating_sub(work) {
                if data.is_empty() {
                    return Err(0xc000009a);
                }
                break;
            }
            work += entry_work;
            if !wildcard(&o.pattern, &e.name.to_string_lossy()) {
                o.cursor += 1;
                continue;
            }
            if emitted == MAX_DIRECTORY_ENTRIES {
                break;
            }
            let name = names(&e.name.to_string_lossy());
            let mut item = if class == 12 {
                vec![0; 12]
            } else {
                vec![
                    0;
                    match class {
                        1 => 64,
                        2 => 68,
                        3 => 94,
                        37 => 104,
                        38 => 80,
                        60 => 88,
                        80 => 96,
                        _ => unreachable!(),
                    }
                ]
            };
            p32(&mut item, 4, (o.cursor + 1) as u32);
            if class == 12 {
                p32(&mut item, 8, name.len() as u32)
            } else {
                let a = match &e.attr {
                    Some(a) => a.clone(),
                    None => host.getattr(e.node).map_err(err)?,
                };
                p64(&mut item, 8, time(a.birthtime.unwrap_or(a.ctime)));
                p64(&mut item, 16, time(a.atime));
                p64(&mut item, 24, time(a.mtime));
                p64(&mut item, 32, time(a.ctime));
                p64(&mut item, 40, a.size);
                p64(&mut item, 48, a.used);
                let directory_link = if a.kind == Kind::Symlink {
                    let path = if o.path.is_empty() {
                        e.name.to_string_lossy().into_owned()
                    } else {
                        format!("{}\\{}", o.path, e.name.to_string_lossy())
                    };
                    super::path::resolve(host, o.export, &path, true)
                        .ok()
                        .and_then(|r| r.found)
                        .is_some_and(|(_, target)| target.kind == Kind::Dir)
                } else {
                    false
                };
                p32(
                    &mut item,
                    56,
                    attrs(&a) | if directory_link { 0x10 } else { 0 },
                );
                p32(&mut item, 60, name.len() as u32);
                if class == 37 {
                    p64(&mut item, 96, e.node.0)
                }
                if class == 38 {
                    p64(&mut item, 72, e.node.0)
                }
                if matches!(class, 60 | 80) {
                    if a.kind == Kind::Symlink {
                        p32(&mut item, 68, 0xa000000c);
                    }
                    p64(&mut item, 72, e.node.0);
                    if class == 80 {
                        p64(&mut item, 80, e.node.0);
                    }
                }
            }
            item.extend(name);
            let padded_data = if data.is_empty() {
                0
            } else {
                (data.len() + 7) & !7
            };
            if padded_data + item.len() > limit {
                if data.is_empty() {
                    return Err(0xc0000023);
                }
                break;
            }
            data.resize(padded_data, 0);
            if let Some(p) = prev {
                let delta = (data.len() - p) as u32;
                p32(&mut data, p, delta);
            }
            prev = Some(data.len());
            data.extend(item);
            emitted += 1;
            o.cursor += 1;
            if b[3] & 2 != 0 {
                break;
            }
        }
        if data.is_empty() {
            return Err(NO_MORE);
        }
        Ok(response(&data))
    }
    fn query(&self, raw: &[u8], host: &dyn Host) -> Result<(u32, Vec<u8>), u32> {
        let b = &raw[64..];
        if b.len() < 40 || get16(b, 0) != Some(41) {
            return Err(INVALID);
        }
        let o = self.open(b, 24)?;
        if b[2] == 1 && matches!(b[3], 4 | 18 | 34 | 35) && o.access & 0x80 == 0 {
            return Err(0xc0000022);
        }
        let a = host.getattr(o.node).map_err(err)?;
        let mut data = match (b[2], b[3]) {
            (1, 4) => {
                let mut x = vec![0; 40];
                p64(&mut x, 0, time(a.birthtime.unwrap_or(a.ctime)));
                p64(&mut x, 8, time(a.atime));
                p64(&mut x, 16, time(a.mtime));
                p64(&mut x, 24, time(a.ctime));
                p32(&mut x, 32, attrs(&a));
                x
            }
            (1, 5) => {
                let mut x = vec![0; 24];
                p64(&mut x, 0, a.used);
                p64(&mut x, 8, a.size);
                p32(&mut x, 16, a.nlink);
                x[20] = u8::from(self.locks.is_pending(o.link));
                x[21] = u8::from(o.dir);
                x
            }
            (1, 6) => {
                let mut x = vec![0; 8];
                p64(&mut x, 0, o.node.0);
                x
            }
            (1, 7 | 17) => vec![0; 4],
            (1, 8) => o.access.to_le_bytes().to_vec(),
            (1, 14) => vec![0; 8],
            (1, 15) => return Err(0xc0000052),
            (1, 16) => vec![0; 4],
            (1, 9) => {
                let n = names(&format!("\\{}", o.path));
                let mut x = vec![0; 4];
                p32(&mut x, 0, n.len() as u32);
                x.extend(n);
                x
            }
            (1, 18) => {
                let mut x = vec![0; 100];
                p64(&mut x, 0, time(a.birthtime.unwrap_or(a.ctime)));
                p64(&mut x, 8, time(a.atime));
                p64(&mut x, 16, time(a.mtime));
                p64(&mut x, 24, time(a.ctime));
                p32(&mut x, 32, attrs(&a));
                p64(&mut x, 40, a.used);
                p64(&mut x, 48, a.size);
                p32(&mut x, 56, a.nlink);
                x[61] = u8::from(o.dir);
                p64(&mut x, 64, o.node.0);
                p32(&mut x, 76, o.access);
                x
            }
            (1, 22) => {
                if o.dir {
                    Vec::new()
                } else {
                    let name = names("::$DATA");
                    let mut x = vec![0; 24];
                    p32(&mut x, 4, name.len() as u32);
                    p64(&mut x, 8, a.size);
                    p64(&mut x, 16, a.used);
                    x.extend(name);
                    x
                }
            }
            (1, 28) => {
                let mut x = vec![0; 16];
                p64(&mut x, 0, a.size);
                x
            }
            (1, 34) => {
                let mut x = vec![0; 56];
                p64(&mut x, 0, time(a.birthtime.unwrap_or(a.ctime)));
                p64(&mut x, 8, time(a.atime));
                p64(&mut x, 16, time(a.mtime));
                p64(&mut x, 24, time(a.ctime));
                p64(&mut x, 32, a.used);
                p64(&mut x, 40, a.size);
                p32(&mut x, 48, attrs(&a));
                x
            }
            (1, 35) => {
                let mut x = vec![0; 8];
                p32(
                    &mut x,
                    0,
                    attrs(&a) | if o.followed_link { 0x400 } else { 0 },
                );
                if a.kind == Kind::Symlink || o.followed_link {
                    p32(&mut x, 4, 0xa000000c);
                }
                x
            }
            (2, 1) => {
                let label = names("stoop");
                let mut x = vec![0; 18];
                p32(&mut x, 8, 1);
                p32(&mut x, 12, label.len() as u32);
                x.extend(label);
                x
            }
            (2, 4) => {
                let mut x = vec![0; 8];
                p32(&mut x, 0, 7);
                p32(&mut x, 4, 0x20);
                x
            }
            (2, 5) => {
                let mut x = vec![0; 12];
                p32(&mut x, 0, 0x00400007);
                p32(&mut x, 4, 255);
                p32(&mut x, 8, 8);
                x.extend(names("NTFS"));
                x
            }
            (2, 7) => {
                let s = host.statfs().map_err(err)?;
                let mut x = vec![0; 32];
                p64(&mut x, 0, s.total_bytes / 4096);
                p64(&mut x, 8, s.avail_bytes / 4096);
                p64(&mut x, 16, s.free_bytes / 4096);
                p32(&mut x, 24, 8);
                p32(&mut x, 28, 512);
                x
            }
            (2, 3) => {
                let s = host.statfs().map_err(err)?;
                let mut x = vec![0; 24];
                p64(&mut x, 0, s.total_bytes / 4096);
                p64(&mut x, 8, s.free_bytes / 4096);
                p32(&mut x, 16, 8);
                p32(&mut x, 20, 512);
                x
            }
            _ => return Err(NOT_SUPPORTED),
        };
        let limit = (get32(b, 4).ok_or(INVALID)? as usize).min(65536);
        let variable = match (b[2], b[3]) {
            (1, 9) => Some((4, 8)),
            (2, 1) => Some((18, 24)),
            (2, 5) => Some((12, 12)),
            _ => None,
        };
        if let Some((prefix, minimum)) = variable {
            if limit < minimum {
                return Err(0xc0000004);
            }
            if data.len() > limit {
                data.truncate(prefix + ((limit - prefix) & !1));
                return Ok((0x80000005, response(&data)));
            }
        } else if data.len() > limit {
            return Err(0xc0000004);
        }
        Ok((0, response(&data)))
    }
    fn set(&mut self, raw: &[u8], host: &dyn Host) -> Result<Vec<u8>, u32> {
        let b = &raw[64..];
        if b.len() < 32 || get16(b, 0) != Some(33) {
            return Err(INVALID);
        }
        let n = get32(b, 4).ok_or(INVALID)? as usize;
        let pos = get16(b, 8).ok_or(INVALID)? as usize;
        if n != 0 && pos < 96 {
            return Err(INVALID);
        }
        let data = raw
            .get(pos..pos.checked_add(n).ok_or(INVALID)?)
            .ok_or(INVALID)?;
        let id = get64(b, 16).ok_or(INVALID)?;
        let manager = Arc::clone(&self.locks);
        let _guard = manager.namespace.lock().unwrap();
        let o = self.opened.get_mut(&id).ok_or(BAD_HANDLE)?;
        if let Some(location) = manager.location(o.link) {
            o.parent = location.parent;
            o.name = location.name;
            o.path = location.path;
        }
        if b[2] != 1 {
            return Err(NOT_SUPPORTED);
        }
        match b[3] {
            4 => {
                if data.len() < 40 {
                    return Err(INVALID);
                }
                if o.access & 0x100 == 0 {
                    return Err(0xc0000022);
                }
                let flags = get32(data, 32).ok_or(INVALID)?;
                let mode = if flags == 0 {
                    None
                } else {
                    let mode = host.getattr(o.node).map_err(err)?.mode;
                    Some(if flags & 1 != 0 {
                        mode & !0o222
                    } else {
                        mode | 0o200
                    })
                };
                host.setattr(
                    o.node,
                    &SetAttr {
                        mode,
                        atime: from_filetime(get64(data, 8).ok_or(INVALID)?),
                        mtime: from_filetime(get64(data, 16).ok_or(INVALID)?),
                        ..Default::default()
                    },
                )
                .map_err(err)?;
                manager.emit(o.export, &o.path, 0x3c);
            }
            10 | 11 | 65 => {
                if o.access & 0x10000 == 0 {
                    return Err(0xc0000022);
                }
                if data.len() < 20 || get64(data, 8) != Some(0) {
                    return Err(INVALID);
                }
                let len = get32(data, 16).ok_or(INVALID)? as usize;
                let path = text(
                    data.get(20..20usize.checked_add(len).ok_or(INVALID)?)
                        .ok_or(INVALID)?,
                )?;
                if std::env::var_os("STOOP_PROBE_DIAG").is_some() {
                    eprintln!(
                        "S3PROBE SMB rename request class={} source={} target={} access={:#x}",
                        b[3], o.path, path, o.access
                    );
                    manager.probe_opens();
                }
                let parts: Vec<&str> = path.split(['\\', '/']).filter(|p| !p.is_empty()).collect();
                if parts.is_empty()
                    || parts
                        .iter()
                        .any(|p| *p == "." || *p == ".." || p.contains(':'))
                {
                    return Err(INVALID);
                }
                let mut target = host.root(o.export);
                for part in &parts[..parts.len() - 1] {
                    let (node, attr) = host.lookup(target, OsStr::new(part)).map_err(err)?;
                    if attr.kind != Kind::Dir {
                        return Err(0xc0000103);
                    }
                    target = node;
                }
                let name = parts[parts.len() - 1];
                let flags = if b[3] == 65 {
                    get32(data, 0).ok_or(INVALID)?
                } else {
                    u32::from(data[0])
                };
                if (b[3] == 65 && flags & !3 != 0) || (b[3] != 65 && flags > 1) {
                    return Err(INVALID);
                }
                let destination = match host.lookup(target, OsStr::new(name)) {
                    Ok(_) if flags & 1 == 0 => return Err(0xc0000035),
                    Ok(_) if b[3] == 11 => return Err(NOT_SUPPORTED),
                    Ok((node, _)) if !manager.can_replace(node, target, name, o.export) => {
                        return Err(0xc0000043)
                    }
                    Ok((node, _)) => Some(node),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                    Err(e) => return Err(err(e)),
                };
                if matches!(b[3], 10 | 65) {
                    if !same_link(host, o.parent, OsStr::new(&o.name), o.node) {
                        return Err(NO_FILE);
                    }
                    let current = match host.lookup(target, OsStr::new(name)) {
                        Ok((node, _)) => Some(node),
                        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                        Err(error) => return Err(err(error)),
                    };
                    if current != destination {
                        return Err(0xc0000022);
                    }
                    host.rename(o.parent, OsStr::new(&o.name), target, OsStr::new(name))
                        .map_err(|error| {
                            let detail = format!("{error:?}");
                            let status = err(error);
                            if std::env::var_os("STOOP_PROBE_DIAG").is_some() {
                                eprintln!(
                                    "S3PROBE SMB rename host_error={detail} ntstatus={status:#010x}"
                                );
                            }
                            status
                        })?;
                    manager.emit(o.export, &o.path, if o.dir { 2 } else { 1 });
                    o.parent = target;
                    o.name = name.to_owned();
                    o.path = parts.join("\\");
                    manager.emit(o.export, &o.path, if o.dir { 2 } else { 1 });
                    self.locks.set_location(
                        o.link,
                        Location {
                            parent: target,
                            name: name.to_owned(),
                            path: parts.join("\\"),
                            export: o.export,
                            directory: o.dir,
                        },
                    );
                } else {
                    host.link(o.node, target, OsStr::new(name)).map_err(err)?;
                    manager.emit(o.export, &parts.join("\\"), if o.dir { 2 } else { 1 });
                }
            }
            13 => {
                if o.access & 0x10000 == 0 {
                    return Err(0xc0000022);
                }
                if data.is_empty() {
                    return Err(INVALID);
                }
                manager.set_disposition(id, data[0] != 0);
            }
            64 => {
                if o.access & 0x10000 == 0 {
                    return Err(0xc0000022);
                }
                let flags = get32(data, 0).ok_or(INVALID)?;
                if flags & !0x1f != 0 {
                    return Err(INVALID);
                }
                if flags & 1 != 0 && flags & 2 != 0 {
                    if !same_link(host, o.parent, OsStr::new(&o.name), o.node) {
                        return Err(NO_FILE);
                    }
                    host.remove(o.parent, OsStr::new(&o.name), o.dir)
                        .map_err(err)?;
                    manager.emit(o.export, &o.path, if o.dir { 2 } else { 1 });
                    manager.clear_link(o.link);
                } else {
                    manager.set_disposition(id, flags & 1 != 0);
                }
            }
            19 | 20 => {
                if o.reparse {
                    return Err(0xc0000010);
                }
                let size = get64(data, 0).ok_or(INVALID)?;
                if o.access & 2 == 0 {
                    return Err(0xc0000022);
                }
                if b[3] == 19 && size >= host.getattr(o.node).map_err(err)?.size {
                    return Ok(vec![2, 0]);
                }
                host.setattr(
                    o.node,
                    &SetAttr {
                        size: Some(size),
                        ..Default::default()
                    },
                )
                .map_err(err)?;
                manager.emit(o.export, &o.path, 0x18);
            }
            _ => return Err(NOT_SUPPORTED),
        }
        Ok(vec![2, 0])
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let manager = Arc::clone(&self.locks);
        let _guard = manager.namespace.lock().unwrap();
        for (id, opened) in &self.opened {
            for pending in manager.release(*id) {
                if same_link(
                    self.host.as_ref(),
                    pending.parent,
                    &pending.name,
                    opened.node,
                ) && self
                    .host
                    .remove(pending.parent, &pending.name, pending.directory)
                    .is_ok()
                {
                    manager.emit(
                        pending.export,
                        &pending.path,
                        if pending.directory { 2 } else { 1 },
                    );
                }
            }
        }
    }
}

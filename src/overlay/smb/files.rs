use super::locks::{Element, Locks};
use crate::overlay::{Attr, Host, Kind, Listing, NewKind, Node, SetAttr};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::io;
use std::sync::Arc;
use std::time::UNIX_EPOCH;

const INVALID: u32 = 0xc000000d;
const NOT_SUPPORTED: u32 = 0xc00000bb;
const NO_FILE: u32 = 0xc0000034;
const NO_MORE: u32 = 0x80000006;
const BAD_HANDLE: u32 = 0xc0000008;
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
fn attrs(a: &Attr) -> u32 {
    match a.kind {
        Kind::Dir => 0x10,
        Kind::Symlink => 0x400,
        _ => 0x80,
    }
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
    if raw.len() % 2 != 0 {
        return Err(INVALID);
    }
    let s = String::from_utf16(
        &raw.chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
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
struct Open {
    node: Node,
    parent: Node,
    name: String,
    dir: bool,
    cursor: usize,
    listing: Option<Arc<Listing>>,
    pattern: String,
    delete: bool,
}
pub(super) struct Files {
    locks: Arc<Locks>,
    opened: HashMap<u64, Open>,
}
impl Files {
    pub(super) fn new(locks: Arc<Locks>) -> Self {
        Self {
            locks,
            opened: HashMap::new(),
        }
    }
    fn open(&self, b: &[u8], offset: usize) -> Result<&Open, u32> {
        let id = get64(b, offset).ok_or(INVALID)?;
        self.opened.get(&id).ok_or(BAD_HANDLE)
    }
    pub(super) fn dispatch(
        &mut self,
        command: u16,
        raw: &[u8],
        host: &dyn Host,
    ) -> Result<Vec<u8>, u32> {
        let b = &raw[64..];
        match command {
            5 => self.create(raw, host),
            6 => {
                if b.len() < 24 || get16(b, 0) != Some(24) {
                    return Err(INVALID);
                }
                let id = get64(b, 8).ok_or(INVALID)?;
                let o = self.opened.remove(&id).ok_or(BAD_HANDLE)?;
                self.locks.release(id);
                if o.delete {
                    host.remove(o.parent, OsStr::new(&o.name), o.dir)
                        .map_err(err)?;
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
                if b.len() < 48 || get16(b, 0) != Some(49) {
                    return Err(INVALID);
                }
                let n = get32(b, 4).ok_or(INVALID)? as usize;
                if n > 1024 * 1024 {
                    return Err(INVALID);
                }
                let off = get64(b, 8).ok_or(INVALID)?;
                let o = self.open(b, 16)?;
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
                if b.len() < 48 || get16(b, 0) != Some(49) {
                    return Err(INVALID);
                }
                let pos = get16(b, 2).ok_or(INVALID)? as usize;
                let n = get32(b, 4).ok_or(INVALID)? as usize;
                let off = get64(b, 8).ok_or(INVALID)?;
                let data = raw
                    .get(pos..pos.checked_add(n).ok_or(INVALID)?)
                    .ok_or(INVALID)?;
                if pos < 112 || n > 1024 * 1024 {
                    return Err(INVALID);
                }
                let o = self.open(b, 16)?;
                if o.dir {
                    return Err(0xc00000ba);
                }
                if self
                    .locks
                    .conflicts(o.node, get64(b, 16).ok_or(INVALID)?, off, n as u64, true)
                {
                    return Err(0xc0000054);
                }
                host.write(o.node, off, data).map_err(err)?;
                let mut r = vec![0; 16];
                p16(&mut r, 0, 17);
                p32(&mut r, 4, n as u32);
                Ok(r)
            }
            10 => {
                if b.len() < 48 || get16(b, 0) != Some(48) {
                    return Err(INVALID);
                }
                let count = get16(b, 2).ok_or(INVALID)? as usize;
                if count == 0 || count > (b.len() - 24) / 24 {
                    return Err(INVALID);
                }
                let owner = get64(b, 8).ok_or(INVALID)?;
                let o = self.opened.get(&owner).ok_or(BAD_HANDLE)?;
                if o.dir {
                    return Err(0xc0000010);
                }
                let mut elements = Vec::with_capacity(count);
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
                    elements.push(Element {
                        offset,
                        length,
                        exclusive: kind == 2,
                        unlock: kind == 4,
                    });
                }
                self.locks.apply(o.node, owner, &elements)?;
                Ok(vec![4, 0, 0, 0])
            }
            14 => self.directory(raw, host),
            16 => self.query(raw, host),
            17 => self.set(raw, host),
            _ => Err(NOT_SUPPORTED),
        }
    }
    fn create(&mut self, raw: &[u8], host: &dyn Host) -> Result<Vec<u8>, u32> {
        let b = &raw[64..];
        if b.len() < 56 || get16(b, 0) != Some(57) {
            return Err(INVALID);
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
        let parts: Vec<&str> = path.split(['\\', '/']).filter(|p| !p.is_empty()).collect();
        if parts
            .iter()
            .any(|p| *p == ".." || *p == "." || p.contains(':'))
        {
            return Err(INVALID);
        }
        let mut parent = host.root(0);
        for part in parts.iter().take(parts.len().saturating_sub(1)) {
            let (node, attr) = host.lookup(parent, OsStr::new(part)).map_err(err)?;
            if attr.kind != Kind::Dir {
                return Err(0xc0000103);
            }
            parent = node;
        }
        let name = parts.last().copied().unwrap_or("");
        let options = get32(b, 40).ok_or(INVALID)?;
        let disposition = get32(b, 36).ok_or(INVALID)?;
        if disposition > 5 {
            return Err(INVALID);
        }
        let mut action = 1u32;
        let (node, attr) = if name.is_empty() {
            (parent, host.getattr(parent).map_err(err)?)
        } else {
            match host.lookup(parent, OsStr::new(name)) {
                Ok((node, attr)) => {
                    if disposition == 2 {
                        return Err(0xc0000035);
                    }
                    if matches!(disposition, 0 | 4 | 5) {
                        if attr.kind == Kind::Dir {
                            return Err(0xc00000ba);
                        }
                        let a = host
                            .setattr(
                                node,
                                &SetAttr {
                                    size: Some(0),
                                    ..Default::default()
                                },
                            )
                            .map_err(err)?;
                        action = 3;
                        (node, a)
                    } else {
                        (node, attr)
                    }
                }
                Err(e)
                    if e.kind() == io::ErrorKind::NotFound
                        && matches!(disposition, 0 | 2 | 3 | 5) =>
                {
                    let kind = if options & 1 != 0 {
                        NewKind::Dir { mode: 0o777 }
                    } else {
                        NewKind::File { mode: 0o666 }
                    };
                    action = 2;
                    host.create(parent, OsStr::new(name), kind, true)
                        .map_err(err)?
                }
                Err(e) => return Err(err(e)),
            }
        };
        if options & 1 != 0 && attr.kind != Kind::Dir {
            return Err(0xc0000103);
        }
        if options & 0x40 != 0 && attr.kind == Kind::Dir {
            return Err(0xc00000ba);
        }
        let id = self.locks.allocate();
        self.opened.insert(
            id,
            Open {
                node,
                parent,
                name: name.to_owned(),
                dir: attr.kind == Kind::Dir,
                cursor: 0,
                listing: None,
                pattern: "*".to_owned(),
                delete: options & 0x1000 != 0,
            },
        );
        let mut out = vec![0; 88];
        p16(&mut out, 0, 89);
        p32(&mut out, 4, action);
        put_attrs(&mut out[8..], &attr);
        p64(&mut out, 64, id);
        p64(&mut out, 72, id);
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
        let length = get16(b, 26).ok_or(INVALID)? as usize;
        if length > 0 && o.listing.is_none() {
            let start = get16(b, 24).ok_or(INVALID)? as usize;
            if start < 96 {
                return Err(INVALID);
            }
            o.pattern = text(
                raw.get(start..start.checked_add(length).ok_or(INVALID)?)
                    .ok_or(INVALID)?,
            )?;
            if o.pattern.contains(['/', '\\', ':']) {
                return Err(INVALID);
            }
        }
        if o.listing.is_none() || b[3] & 0x11 != 0 {
            o.listing = Some(host.list(o.node, true).map_err(err)?);
            o.cursor = 0;
        }
        let limit = get32(b, 28).ok_or(INVALID)? as usize;
        let list = o.listing.as_ref().unwrap();
        let mut data = Vec::new();
        let mut prev = None;
        while o.cursor < list.entries.len() {
            let e = &list.entries[o.cursor];
            if !wildcard(&o.pattern, &e.name.to_string_lossy()) {
                o.cursor += 1;
                continue;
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
                p32(&mut item, 56, attrs(&a));
                p32(&mut item, 60, name.len() as u32);
                if class == 37 {
                    p64(&mut item, 96, e.node.0)
                }
                if class == 38 {
                    p64(&mut item, 72, e.node.0)
                }
            }
            item.extend(name);
            let padded = (item.len() + 7) & !7;
            item.resize(padded, 0);
            if data.len() + item.len() > limit {
                if data.is_empty() {
                    return Err(0xc0000023);
                }
                break;
            }
            if let Some(p) = prev {
                let delta = (data.len() - p) as u32;
                p32(&mut data, p, delta);
            }
            prev = Some(data.len());
            data.extend(item);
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
    fn query(&self, raw: &[u8], host: &dyn Host) -> Result<Vec<u8>, u32> {
        let b = &raw[64..];
        if b.len() < 40 || get16(b, 0) != Some(41) {
            return Err(INVALID);
        }
        let o = self.open(b, 24)?;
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
                x[21] = u8::from(o.dir);
                x
            }
            (1, 6) => {
                let mut x = vec![0; 8];
                p64(&mut x, 0, o.node.0);
                x
            }
            (1, 9) => {
                let n = names(&format!("\\{}", o.name));
                let mut x = vec![0; 4];
                p32(&mut x, 0, n.len() as u32);
                x.extend(n);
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
        let limit = get32(b, 4).ok_or(INVALID)? as usize;
        if data.len() > limit {
            data.truncate(limit);
            return Err(0x80000005);
        }
        Ok(response(&data))
    }
    fn set(&mut self, raw: &[u8], host: &dyn Host) -> Result<Vec<u8>, u32> {
        let b = &raw[64..];
        if b.len() < 32 || get16(b, 0) != Some(33) {
            return Err(INVALID);
        }
        let n = get32(b, 4).ok_or(INVALID)? as usize;
        let pos = get16(b, 8).ok_or(INVALID)? as usize;
        let data = raw
            .get(pos..pos.checked_add(n).ok_or(INVALID)?)
            .ok_or(INVALID)?;
        let id = get64(b, 16).ok_or(INVALID)?;
        let o = self.opened.get_mut(&id).ok_or(BAD_HANDLE)?;
        if b[2] != 1 {
            return Err(NOT_SUPPORTED);
        }
        match b[3] {
            10 | 11 => {
                if data.len() < 20 || get64(data, 8) != Some(0) {
                    return Err(INVALID);
                }
                let len = get32(data, 16).ok_or(INVALID)? as usize;
                let path = text(
                    data.get(20..20usize.checked_add(len).ok_or(INVALID)?)
                        .ok_or(INVALID)?,
                )?;
                let parts: Vec<&str> = path.split(['\\', '/']).filter(|p| !p.is_empty()).collect();
                if parts.is_empty()
                    || parts
                        .iter()
                        .any(|p| *p == "." || *p == ".." || p.contains(':'))
                {
                    return Err(INVALID);
                }
                let mut target = host.root(0);
                for part in &parts[..parts.len() - 1] {
                    let (node, attr) = host.lookup(target, OsStr::new(part)).map_err(err)?;
                    if attr.kind != Kind::Dir {
                        return Err(0xc0000103);
                    }
                    target = node;
                }
                let name = parts[parts.len() - 1];
                match host.lookup(target, OsStr::new(name)) {
                    Ok(_) if data[0] == 0 => return Err(0xc0000035),
                    Ok(_) if b[3] == 11 => return Err(NOT_SUPPORTED),
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(err(e)),
                }
                if b[3] == 10 {
                    host.rename(o.parent, OsStr::new(&o.name), target, OsStr::new(name))
                        .map_err(err)?;
                    o.parent = target;
                    o.name = name.to_owned();
                } else {
                    host.link(o.node, target, OsStr::new(name)).map_err(err)?;
                }
            }
            13 => {
                if data.is_empty() {
                    return Err(INVALID);
                }
                o.delete = data[0] != 0
            }
            19 | 20 => {
                let size = get64(data, 0).ok_or(INVALID)?;
                host.setattr(
                    o.node,
                    &SetAttr {
                        size: Some(size),
                        ..Default::default()
                    },
                )
                .map_err(err)?;
            }
            _ => return Err(NOT_SUPPORTED),
        }
        Ok(vec![2, 0])
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        for id in self.opened.keys() {
            self.locks.release(*id);
        }
    }
}

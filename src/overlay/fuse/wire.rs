//! Linux FUSE request and reply framing.

use std::io;

pub const HEADER_LEN: usize = 40;
pub const OUT_HEADER_LEN: usize = 16;
pub const MAX_IO: usize = 1024 * 1024;
pub const MAX_REQUEST: usize = MAX_IO + 4096;
pub const FUSE_ASYNC_READ: u32 = 1 << 0;
pub const FUSE_BIG_WRITES: u32 = 1 << 5;
pub const FUSE_AUTO_INVAL_DATA: u32 = 1 << 12;
pub const FUSE_NO_OPEN_SUPPORT: u32 = 1 << 17;
pub const FUSE_MAX_PAGES: u32 = 1 << 22;
pub const FOPEN_KEEP_CACHE: u32 = 1 << 1;

#[derive(Debug)]
pub struct Request<'a> {
    pub opcode: u32,
    pub unique: u64,
    pub nodeid: u64,
    pub uid: u32,
    pub gid: u32,
    pub body: &'a [u8],
}

impl<'a> Request<'a> {
    pub fn parse(bytes: &'a [u8]) -> io::Result<Self> {
        if bytes.len() < HEADER_LEN || bytes.len() > MAX_REQUEST {
            return Err(invalid());
        }
        let len = get_u32(bytes, 0)? as usize;
        if len != bytes.len() {
            return Err(invalid());
        }
        Ok(Self {
            opcode: get_u32(bytes, 4)?,
            unique: get_u64(bytes, 8)?,
            nodeid: get_u64(bytes, 16)?,
            uid: get_u32(bytes, 24)?,
            gid: get_u32(bytes, 28)?,
            body: &bytes[HEADER_LEN..],
        })
    }
}

pub fn invalid() -> io::Error {
    io::Error::from_raw_os_error(libc::EINVAL)
}

pub fn get_u32(bytes: &[u8], offset: usize) -> io::Result<u32> {
    let end = offset.checked_add(4).ok_or_else(invalid)?;
    let data: [u8; 4] = bytes
        .get(offset..end)
        .ok_or_else(invalid)?
        .try_into()
        .map_err(|_| invalid())?;
    Ok(u32::from_ne_bytes(data))
}

pub fn get_u64(bytes: &[u8], offset: usize) -> io::Result<u64> {
    let end = offset.checked_add(8).ok_or_else(invalid)?;
    let data: [u8; 8] = bytes
        .get(offset..end)
        .ok_or_else(invalid)?
        .try_into()
        .map_err(|_| invalid())?;
    Ok(u64::from_ne_bytes(data))
}

pub fn names(bytes: &[u8], count: usize) -> io::Result<Vec<&[u8]>> {
    let mut rest = bytes;
    let mut result = Vec::with_capacity(count);
    for _ in 0..count {
        let end = rest.iter().position(|b| *b == 0).ok_or_else(invalid)?;
        result.push(&rest[..end]);
        rest = &rest[end + 1..];
    }
    if !rest.is_empty() {
        return Err(invalid());
    }
    Ok(result)
}

pub fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_ne_bytes());
}

pub fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_ne_bytes());
}

pub fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_ne_bytes());
}

pub fn response(unique: u64, error: i32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(OUT_HEADER_LEN + payload.len());
    put_u32(&mut out, (OUT_HEADER_LEN + payload.len()) as u32);
    out.extend_from_slice(&error.to_ne_bytes());
    put_u64(&mut out, unique);
    out.extend_from_slice(payload);
    out
}

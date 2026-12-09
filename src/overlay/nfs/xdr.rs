//! XDR primitives and ONC RPC record marking used by NFSv3.

use std::io::{self, Read, Write};

const LAST_FRAGMENT: u32 = 1 << 31;
// Bound allocations made from untrusted record headers.
const MAX_RECORD: usize = 16 * 1024 * 1024;

pub(super) struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub(super) fn u32(&mut self) -> io::Result<u32> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes(bytes.try_into().unwrap()))
    }

    pub(super) fn u64(&mut self) -> io::Result<u64> {
        let bytes = self.take(8)?;
        Ok(u64::from_be_bytes(bytes.try_into().unwrap()))
    }

    pub(super) fn boolean(&mut self) -> io::Result<bool> {
        match self.u32()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(invalid("invalid XDR boolean")),
        }
    }

    pub(super) fn fixed(&mut self, len: usize) -> io::Result<&'a [u8]> {
        let data = self.take(len)?;
        let padding = (4 - (len % 4)) % 4;
        self.take(padding)?;
        Ok(data)
    }

    pub(super) fn opaque(&mut self, limit: usize) -> io::Result<&'a [u8]> {
        let len = self.u32()? as usize;
        if len > limit {
            return Err(invalid("XDR opaque value exceeds limit"));
        }
        self.fixed(len)
    }

    fn take(&mut self, len: usize) -> io::Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| invalid("XDR length overflow"))?;
        let data = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| invalid("truncated XDR value"))?;
        self.pos = end;
        Ok(data)
    }
}

#[derive(Default)]
pub(super) struct Encoder {
    pub(super) data: Vec<u8>,
}

impl Encoder {
    pub(super) fn u32(&mut self, value: u32) {
        self.data.extend_from_slice(&value.to_be_bytes());
    }

    pub(super) fn u64(&mut self, value: u64) {
        self.data.extend_from_slice(&value.to_be_bytes());
    }

    pub(super) fn boolean(&mut self, value: bool) {
        self.u32(u32::from(value));
    }

    pub(super) fn fixed(&mut self, bytes: &[u8]) {
        self.data.extend_from_slice(bytes);
        self.data
            .resize(self.data.len() + (4 - bytes.len() % 4) % 4, 0);
    }

    pub(super) fn opaque(&mut self, bytes: &[u8]) -> io::Result<()> {
        let len = u32::try_from(bytes.len()).map_err(|_| invalid("XDR opaque value too large"))?;
        self.u32(len);
        self.fixed(bytes);
        Ok(())
    }
}

pub(super) fn read_record(reader: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut record = Vec::new();
    loop {
        let mut marker = [0; 4];
        reader.read_exact(&mut marker)?;
        let marker = u32::from_be_bytes(marker);
        let len = (marker & !LAST_FRAGMENT) as usize;
        let end = record
            .len()
            .checked_add(len)
            .ok_or_else(|| invalid("RPC record length overflow"))?;
        if end > MAX_RECORD {
            return Err(invalid("RPC record exceeds limit"));
        }
        let start = record.len();
        record.resize(end, 0);
        reader.read_exact(&mut record[start..])?;
        if marker & LAST_FRAGMENT != 0 {
            return Ok(record);
        }
    }
}

pub(super) fn write_record(writer: &mut impl Write, data: &[u8]) -> io::Result<()> {
    if data.len() > MAX_RECORD {
        return Err(invalid("RPC record exceeds limit"));
    }
    let mut framed = Vec::with_capacity(data.len() + 4);
    framed.extend_from_slice(&(LAST_FRAGMENT | data.len() as u32).to_be_bytes());
    framed.extend_from_slice(data);
    writer.write_all(&framed)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opaque_roundtrip_and_padding() {
        let mut e = Encoder::default();
        e.u32(5);
        e.u64(9);
        e.boolean(true);
        e.opaque(b"abc").unwrap();
        e.u32(17);
        let mut d = Decoder::new(&e.data);
        assert_eq!(d.u32().unwrap(), 5);
        assert_eq!(d.u64().unwrap(), 9);
        assert!(d.boolean().unwrap());
        assert_eq!(d.opaque(3).unwrap(), b"abc");
        assert_eq!(d.u32().unwrap(), 17);
        assert!(d.u32().is_err());
    }

    #[test]
    fn rejects_invalid_values_and_fragments() {
        assert!(Decoder::new(&[0, 0, 0, 2]).boolean().is_err());
        assert!(Decoder::new(&[0, 0, 0, 3, 1, 2]).opaque(3).is_err());
        assert!(Decoder::new(&[0, 0, 0, 3, 1, 2, 3, 0]).opaque(2).is_err());
        let mut fragments = vec![0, 0, 0, 2, 1, 2, 128, 0, 0, 1, 3];
        assert_eq!(read_record(&mut fragments.as_slice()).unwrap(), [1, 2, 3]);
        fragments.pop();
        assert!(read_record(&mut fragments.as_slice()).is_err());
        let mut wire = Vec::new();
        write_record(&mut wire, b"ok").unwrap();
        assert_eq!(read_record(&mut wire.as_slice()).unwrap(), b"ok");
    }
}

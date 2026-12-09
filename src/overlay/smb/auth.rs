use super::digest::{hmac_md5, ntlmv2_key};
use ring::rand::{SecureRandom, SystemRandom};
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

const NTLM: &[u8] = b"NTLMSSP\0";
const SPNEGO_OID: &[u8] = &[0x2b, 6, 1, 5, 5, 2];
const NTLM_OID: &[u8] = &[0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 10];

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid NTLM or SPNEGO token")
}
fn u16le(p: &[u8], off: usize) -> io::Result<u16> {
    Ok(u16::from_le_bytes(
        p.get(off..off + 2).ok_or_else(invalid)?.try_into().unwrap(),
    ))
}
fn u32le(p: &[u8], off: usize) -> io::Result<u32> {
    Ok(u32::from_le_bytes(
        p.get(off..off + 4).ok_or_else(invalid)?.try_into().unwrap(),
    ))
}
fn field(p: &[u8], off: usize) -> io::Result<&[u8]> {
    let len = u16le(p, off)? as usize;
    if (u16le(p, off + 2)? as usize) < len {
        return Err(invalid());
    }
    let start = u32le(p, off + 4)? as usize;
    p.get(start..start.checked_add(len).ok_or_else(invalid)?)
        .ok_or_else(invalid)
}
fn put_field(p: &mut Vec<u8>, off: usize, value: &[u8]) {
    p[off..off + 2].copy_from_slice(&(value.len() as u16).to_le_bytes());
    p[off + 2..off + 4].copy_from_slice(&(value.len() as u16).to_le_bytes());
    let start = p.len() as u32;
    p[off + 4..off + 8].copy_from_slice(&start.to_le_bytes());
    p.extend_from_slice(value);
}
fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}
fn decode16(p: &[u8]) -> io::Result<String> {
    if !p.len().is_multiple_of(2) {
        return Err(invalid());
    }
    String::from_utf16(
        &p.chunks_exact(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .collect::<Vec<_>>(),
    )
    .map_err(|_| invalid())
}
fn der(tag: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if data.len() < 128 {
        out.push(data.len() as u8);
    } else {
        let n = data.len().to_be_bytes();
        let first = n.iter().position(|x| *x != 0).unwrap();
        out.push(0x80 | (n.len() - first) as u8);
        out.extend_from_slice(&n[first..]);
    }
    out.extend_from_slice(data);
    out
}
fn parse_der(p: &[u8]) -> io::Result<(u8, &[u8], &[u8])> {
    if p.len() < 2 {
        return Err(invalid());
    }
    let mut pos = 2usize;
    let mut n = p[1] as usize;
    if n & 128 != 0 {
        let count = n & 127;
        if count == 0 || count > 4 || p.len() < 2 + count {
            return Err(invalid());
        }
        n = 0;
        for b in &p[2..2 + count] {
            n = (n << 8) | *b as usize;
        }
        if n < 128 {
            return Err(invalid());
        }
        pos += count;
    }
    let end = pos.checked_add(n).ok_or_else(invalid)?;
    if end > p.len() {
        return Err(invalid());
    }
    Ok((p[0], &p[pos..end], &p[end..]))
}
fn unwrap_token(input: &[u8]) -> io::Result<(Vec<u8>, bool)> {
    if input.starts_with(NTLM) {
        return Ok((input.to_vec(), true));
    }
    let (mut tag, mut body, rest) = parse_der(input)?;
    if !rest.is_empty() {
        return Err(invalid());
    }
    if tag == 0x60 {
        let (t, oid, remaining) = parse_der(body)?;
        if t != 6 || oid != SPNEGO_OID {
            return Err(invalid());
        }
        let (t, v, r) = parse_der(remaining)?;
        if !r.is_empty() {
            return Err(invalid());
        }
        tag = t;
        body = v;
    }
    if tag != 0xa0 && tag != 0xa1 {
        return Err(invalid());
    }
    let initial = tag == 0xa0;
    let (t, mut values, r) = parse_der(body)?;
    if t != 0x30 || !r.is_empty() {
        return Err(invalid());
    }
    let mut offered = !initial;
    let mut token = None;
    while !values.is_empty() {
        let (outer, v, rem) = parse_der(values)?;
        values = rem;
        let (inner, mut data, tail) = parse_der(v)?;
        if !tail.is_empty() {
            return Err(invalid());
        }
        if initial && outer == 0xa0 {
            if inner != 0x30 {
                return Err(invalid());
            }
            while !data.is_empty() {
                let (tag, oid, rest) = parse_der(data)?;
                data = rest;
                if tag != 6 {
                    return Err(invalid());
                }
                offered |= oid == NTLM_OID;
            }
        } else if outer == 0xa2 {
            if inner != 4 || token.is_some() {
                return Err(invalid());
            }
            token = Some(data.to_vec());
        }
    }
    if !offered {
        return Err(invalid());
    }
    Ok((token.ok_or_else(invalid)?, false))
}
fn wrap(token: &[u8], state: u8, first: bool) -> Vec<u8> {
    let mut p = der(0xa0, &der(0x0a, &[state]));
    if first {
        p.extend(der(0xa1, &der(6, NTLM_OID)));
    }
    if !token.is_empty() {
        p.extend(der(0xa2, &der(4, token)));
    }
    der(0xa1, &der(0x30, &p))
}
pub(super) fn hint() -> Vec<u8> {
    let mut body = der(0xa0, &der(0x30, &der(6, NTLM_OID)));
    body.extend(der(
        0xa3,
        &der(
            0x30,
            &der(0xa0, &der(0x1b, b"not_defined_in_RFC4178@please_ignore")),
        ),
    ));
    let mut outer = der(6, SPNEGO_OID);
    outer.extend(der(0xa0, &der(0x30, &body)));
    der(0x60, &outer)
}
fn av(out: &mut Vec<u8>, id: u16, value: &[u8]) {
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(&(value.len() as u16).to_le_bytes());
    out.extend_from_slice(value);
}

pub(super) struct Exchange {
    challenge: [u8; 8],
    negotiate: Vec<u8>,
    challenge_msg: Vec<u8>,
    raw: bool,
    flags: u32,
}
impl Exchange {
    pub(super) fn start(input: &[u8]) -> io::Result<(Self, Vec<u8>)> {
        let (token, raw) = unwrap_token(input)?;
        if token.len() < 32 || !token.starts_with(NTLM) || u32le(&token, 8)? != 1 {
            return Err(invalid());
        }
        let flags = u32le(&token, 12)?;
        if flags & 1 == 0 {
            return Err(invalid());
        }
        field(&token, 16)?;
        field(&token, 24)?;
        // Do not negotiate key exchange. The exported key is the session base key.
        let flags = (0x0000_0001
            | 0x0000_0200
            | 0x0000_8000
            | 0x0008_0000
            | 0x0080_0000
            | 0x2000_0000
            | 0x8000_0000
            | 0x0002_0000
            | 0x0000_0004
            | 0x0200_0000
            | (flags & 0x10))
            & flags
            | 0x0080_0000;
        let mut nonce = [0u8; 8];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| io::Error::other("random generator failed"))?;
        let mut attrs = Vec::new();
        av(&mut attrs, 2, &utf16("WORKGROUP"));
        av(&mut attrs, 1, &utf16("STOOP"));
        av(&mut attrs, 4, &utf16("workgroup"));
        av(&mut attrs, 3, &utf16("stoop"));
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| invalid())?
            .as_nanos()
            / 100
            + 116_444_736_000_000_000;
        av(&mut attrs, 7, &(stamp as u64).to_le_bytes());
        av(&mut attrs, 0, &[]);
        let mut msg = vec![0u8; 56];
        msg[..8].copy_from_slice(NTLM);
        msg[8..12].copy_from_slice(&2u32.to_le_bytes());
        msg[20..24].copy_from_slice(&flags.to_le_bytes());
        msg[24..32].copy_from_slice(&nonce);
        msg[48..56].copy_from_slice(&[10, 0, 0, 0, 0, 0, 0, 15]);
        put_field(&mut msg, 12, &utf16("WORKGROUP"));
        put_field(&mut msg, 40, &attrs);
        let response = if raw {
            msg.clone()
        } else {
            wrap(&msg, 1, true)
        };
        Ok((
            Self {
                challenge: nonce,
                negotiate: token,
                challenge_msg: msg,
                raw,
                flags,
            },
            response,
        ))
    }
    pub(super) fn finish(self, input: &[u8], password: &str) -> io::Result<([u8; 16], Vec<u8>)> {
        let (token, raw) = unwrap_token(input)?;
        if raw != self.raw || token.len() < 64 || !token.starts_with(NTLM) || u32le(&token, 8)? != 3
        {
            return Err(invalid());
        }
        let fields: Vec<&[u8]> = (0..6)
            .map(|i| field(&token, 12 + i * 8))
            .collect::<io::Result<_>>()?;
        let domain = decode16(fields[2])?;
        let user = decode16(fields[3])?;
        if !user.eq_ignore_ascii_case("ovnfs") {
            return Err(invalid());
        }
        let flags = u32le(&token, 60)?;
        if flags & 0x4000_0000 != 0 || (flags & self.flags & 1) == 0 {
            return Err(invalid());
        }
        let nt = fields[1];
        if nt.len() < 48 || nt[16..24] != [1, 1, 0, 0, 0, 0, 0, 0] {
            return Err(invalid());
        }
        let blob = &nt[16..];
        let mut attrs = &blob[28..];
        let mut mic_required = false;
        let mut terminated = false;
        while attrs.len() >= 4 {
            let id = u16le(attrs, 0)?;
            let n = u16le(attrs, 2)? as usize;
            attrs = &attrs[4..];
            if attrs.len() < n {
                return Err(invalid());
            }
            if id == 0 {
                if n != 0 {
                    return Err(invalid());
                }
                terminated = true;
                break;
            }
            if id == 6 && n == 4 {
                mic_required = u32le(attrs, 0)? & 2 != 0;
            }
            attrs = &attrs[n..];
        }
        if !terminated {
            return Err(invalid());
        }
        let key = ntlmv2_key(password, &user, &domain);
        let mut proof_input = self.challenge.to_vec();
        proof_input.extend_from_slice(blob);
        let proof = hmac_md5(&key, &proof_input);
        #[allow(deprecated)]
        ring::constant_time::verify_slices_are_equal(&proof, &nt[..16]).map_err(|_| invalid())?;
        let session = hmac_md5(&key, &nt[..16]);
        let pos = if flags & 0x0200_0000 != 0 { 72 } else { 64 };
        let first = (0..6)
            .filter(|&i| !fields[i].is_empty())
            .map(|i| u32le(&token, 16 + 8 * i).map(|x| x as usize))
            .collect::<io::Result<Vec<_>>>()?
            .into_iter()
            .min()
            .unwrap_or(token.len());
        let has_mic = first >= pos + 16 && token.len() >= pos + 16;
        if mic_required && !has_mic {
            return Err(invalid());
        }
        if has_mic {
            let mut payload = self.negotiate;
            payload.extend_from_slice(&self.challenge_msg);
            let mut clean = token.clone();
            clean[pos..pos + 16].fill(0);
            payload.extend_from_slice(&clean);
            let expected = hmac_md5(&session, &payload);
            #[allow(deprecated)]
            ring::constant_time::verify_slices_are_equal(&expected, &token[pos..pos + 16])
                .map_err(|_| invalid())?;
        }
        Ok((session, if raw { Vec::new() } else { wrap(&[], 0, false) }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .chunks_exact(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn challenge_advertises_server_supplied_target_info() {
        let mut negotiate = vec![0u8; 32];
        negotiate[..8].copy_from_slice(NTLM);
        negotiate[8..12].copy_from_slice(&1u32.to_le_bytes());
        negotiate[12..16].copy_from_slice(&1u32.to_le_bytes());
        let (_, challenge) = Exchange::start(&negotiate).unwrap();
        assert!(!field(&challenge, 40).unwrap().is_empty());
        assert_ne!(u32le(&challenge, 20).unwrap() & 0x0080_0000, 0);
    }

    #[test]
    fn microsoft_ntlmv2_vector() {
        let key = ntlmv2_key("Password", "User", "Domain");
        let mut input = unhex("0123456789abcdef");
        input.extend(unhex("01010000000000000000000000000000aaaaaaaaaaaaaaaa0000000002000c0044006f006d00610069006e0001000c005300650072007600650072000000000000000000"));
        let proof = hmac_md5(&key, &input);
        assert_eq!(proof.as_slice(), unhex("68cd0ab851e51c96aabc927bebef6a1c"));
        assert_eq!(
            hmac_md5(&key, &proof).as_slice(),
            unhex("8de40ccadbc14a82f15cb0ad0de95ca3")
        );
    }

    #[test]
    fn exchange_checks_password_and_mic() {
        for (password, tamper) in [("correct", false), ("wrong", false), ("correct", true)] {
            let mut negotiate = vec![0u8; 32];
            negotiate[..8].copy_from_slice(NTLM);
            negotiate[8..12].copy_from_slice(&1u32.to_le_bytes());
            negotiate[12..16].copy_from_slice(&0x00880211u32.to_le_bytes());
            let (exchange, challenge) = Exchange::start(&negotiate).unwrap();
            let flags = u32le(&challenge, 20).unwrap();
            let mut blob = vec![0u8; 28];
            blob[..2].copy_from_slice(&[1, 1]);
            blob[16..24].copy_from_slice(b"client12");
            blob.extend_from_slice(field(&challenge, 40).unwrap());
            blob.extend_from_slice(&[0; 4]);
            let key = ntlmv2_key(password, "ovnfs", "WORKGROUP");
            let mut data = challenge[24..32].to_vec();
            data.extend_from_slice(&blob);
            let proof = hmac_md5(&key, &data);
            let mut nt = proof.to_vec();
            nt.extend_from_slice(&blob);
            let mut packet = vec![0u8; 80];
            packet[..8].copy_from_slice(NTLM);
            packet[8..12].copy_from_slice(&3u32.to_le_bytes());
            packet[60..64].copy_from_slice(&flags.to_le_bytes());
            for (i, value) in [
                vec![],
                nt,
                utf16("WORKGROUP"),
                utf16("ovnfs"),
                utf16("CLIENT"),
                vec![],
            ]
            .iter()
            .enumerate()
            {
                put_field(&mut packet, 12 + 8 * i, value);
            }
            let session = hmac_md5(&key, &proof);
            let mut transcript = negotiate.clone();
            transcript.extend_from_slice(&challenge);
            transcript.extend_from_slice(&packet);
            packet[64..80].copy_from_slice(&hmac_md5(&session, &transcript));
            if tamper {
                packet[64] ^= 1;
            }
            let result = exchange.finish(&packet, "correct");
            if password == "correct" && !tamper {
                assert_eq!(result.unwrap().0, hmac_md5(&key, &proof));
            } else {
                assert!(result.is_err());
            }
        }
    }
}

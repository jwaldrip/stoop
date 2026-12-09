use super::digest::{hmac_md5, ntlmv2_key};
use ring::rand::{SecureRandom, SystemRandom};
use std::io;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
        &p.as_chunks::<2>()
            .0
            .iter()
            .map(|b| u16::from_le_bytes(*b))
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
fn unwrap_token(input: &[u8], initial: bool) -> io::Result<Vec<u8>> {
    let (mut tag, mut body, rest) = parse_der(input)?;
    if !rest.is_empty() {
        return Err(invalid());
    }
    if initial {
        if tag != 0x60 {
            return Err(invalid());
        }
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
    if tag != if initial { 0xa0 } else { 0xa1 } {
        return Err(invalid());
    }
    let (t, mut values, r) = parse_der(body)?;
    if t != 0x30 || !r.is_empty() {
        return Err(invalid());
    }
    let mut offered = !initial;
    let mut mechanism_list = false;
    let mut token = None;
    while !values.is_empty() {
        let (outer, v, rem) = parse_der(values)?;
        values = rem;
        let (inner, mut data, tail) = parse_der(v)?;
        if !tail.is_empty() {
            return Err(invalid());
        }
        if initial && outer == 0xa0 {
            if inner != 0x30 || mechanism_list {
                return Err(invalid());
            }
            mechanism_list = true;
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
    token.ok_or_else(invalid)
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
    flags: u32,
    timestamp: u64,
    started: Instant,
}
impl Exchange {
    pub(super) fn start(input: &[u8]) -> io::Result<(Self, Vec<u8>)> {
        let token = unwrap_token(input, true)?;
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
        let response = wrap(&msg, 1, true);
        Ok((
            Self {
                challenge: nonce,
                negotiate: token,
                challenge_msg: msg,
                flags,
                timestamp: stamp as u64,
                started: Instant::now(),
            },
            response,
        ))
    }
    pub(super) fn finish(self, input: &[u8], password: &str) -> io::Result<([u8; 16], Vec<u8>)> {
        if self.started.elapsed() >= Duration::from_secs(10) {
            return Err(invalid());
        }
        let token = unwrap_token(input, false)?;
        if token.len() < 64 || !token.starts_with(NTLM) || u32le(&token, 8)? != 3 {
            return Err(invalid());
        }
        let flags = u32le(&token, 60)?;
        const NEGOTIATED: u32 = 0x0000_0001
            | 0x0000_0010
            | 0x0000_0200
            | 0x0000_8000
            | 0x0008_0000
            | 0x0080_0000
            | 0x0200_0000
            | 0x2000_0000
            | 0x4000_0000
            | 0x8000_0000;
        if flags & NEGOTIATED != self.flags & NEGOTIATED {
            return Err(invalid());
        }
        let pos = if flags & 0x0200_0000 != 0 { 72 } else { 64 };
        let fields: Vec<&[u8]> = (0..6)
            .map(|i| field(&token, 12 + i * 8))
            .collect::<io::Result<_>>()?;
        let mut ranges = Vec::new();
        for (i, value) in fields.iter().enumerate() {
            if !value.is_empty() {
                let start = u32le(&token, 16 + i * 8)? as usize;
                let end = start.checked_add(value.len()).ok_or_else(invalid)?;
                if start < pos || ranges.iter().any(|&(a, b)| start < b && a < end) {
                    return Err(invalid());
                }
                ranges.push((start, end));
            }
        }
        if !fields[5].is_empty() {
            return Err(invalid());
        }
        let domain = decode16(fields[2])?;
        let user = decode16(fields[3])?;
        if !user.eq_ignore_ascii_case("ovnfs") {
            return Err(invalid());
        }
        let nt = fields[1];
        if nt.len() < 52 || nt[16..24] != [1, 1, 0, 0, 0, 0, 0, 0] {
            return Err(invalid());
        }
        let blob = &nt[16..];
        if blob[8..16] != self.timestamp.to_le_bytes() || blob[24..28] != [0; 4] {
            return Err(invalid());
        }
        let mut attrs = &blob[28..];
        let mut mic_required = false;
        let mut timestamp_seen = false;
        let mut seen = std::collections::BTreeSet::new();
        loop {
            let id = u16le(attrs, 0)?;
            let n = u16le(attrs, 2)? as usize;
            attrs = &attrs[4..];
            if attrs.len() < n {
                return Err(invalid());
            }
            if id == 0 {
                if n != 0 || attrs != [0; 4] || !timestamp_seen {
                    return Err(invalid());
                }
                break;
            }
            if !seen.insert(id) {
                return Err(invalid());
            }
            if id == 6 {
                if n != 4 {
                    return Err(invalid());
                }
                mic_required = u32le(attrs, 0)? & 2 != 0;
            }
            if id == 7 {
                if n != 8 || attrs[..8] != self.timestamp.to_le_bytes() {
                    return Err(invalid());
                }
                timestamp_seen = true;
            }
            attrs = &attrs[n..];
        }
        // The client's AV flags, not an arbitrary gap before the payload, signal a MIC.
        if mic_required && (token.len() < pos + 16 || ranges.iter().any(|&(a, _)| a < pos + 16)) {
            return Err(invalid());
        }
        let key = ntlmv2_key(password, &user, &domain);
        let mut proof_input = self.challenge.to_vec();
        proof_input.extend_from_slice(blob);
        let proof = hmac_md5(&key, &proof_input);
        #[allow(deprecated)]
        ring::constant_time::verify_slices_are_equal(&proof, &nt[..16]).map_err(|_| invalid())?;
        let session = hmac_md5(&key, &nt[..16]);
        if mic_required {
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
        Ok((session, wrap(&[], 0, false)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }

    fn initial(token: &[u8]) -> Vec<u8> {
        let mut fields = der(0xa0, &der(0x30, &der(6, NTLM_OID)));
        fields.extend(der(0xa2, &der(4, token)));
        let mut body = der(6, SPNEGO_OID);
        body.extend(der(0xa0, &der(0x30, &fields)));
        der(0x60, &body)
    }

    fn reply(token: &[u8]) -> Vec<u8> {
        der(0xa1, &der(0x30, &der(0xa2, &der(4, token))))
    }

    fn fixture(extra_av: &[u8], tail: &[u8], bad_timestamp: bool) -> (Exchange, Vec<u8>) {
        let mut negotiate = vec![0u8; 32];
        negotiate[..8].copy_from_slice(NTLM);
        negotiate[8..12].copy_from_slice(&1u32.to_le_bytes());
        negotiate[12..16].copy_from_slice(&0x0088_0211u32.to_le_bytes());
        let (exchange, challenge) = Exchange::start(&initial(&negotiate)).unwrap();
        let challenge = unwrap_token(&challenge, false).unwrap();
        let attrs = field(&challenge, 40).unwrap();
        let mut remaining = attrs;
        let mut timestamp = [0; 8];
        while u16le(remaining, 0).unwrap() != 0 {
            let len = u16le(remaining, 2).unwrap() as usize;
            if u16le(remaining, 0).unwrap() == 7 {
                timestamp.copy_from_slice(&remaining[4..12]);
            }
            remaining = &remaining[4 + len..];
        }
        let mut blob = vec![0; 28];
        blob[..2].copy_from_slice(&[1, 1]);
        if !bad_timestamp {
            blob[8..16].copy_from_slice(&timestamp);
        }
        blob[16..24].copy_from_slice(b"client12");
        blob.extend_from_slice(&attrs[..attrs.len() - 4]);
        blob.extend_from_slice(extra_av);
        blob.extend_from_slice(&[0; 4]);
        blob.extend_from_slice(tail);
        let key = ntlmv2_key("correct", "ovnfs", "WORKGROUP");
        let mut input = challenge[24..32].to_vec();
        input.extend_from_slice(&blob);
        let mut nt = hmac_md5(&key, &input).to_vec();
        nt.extend(blob);
        let mut token = vec![0; 64];
        token[..8].copy_from_slice(NTLM);
        token[8..12].copy_from_slice(&3u32.to_le_bytes());
        token[60..64].copy_from_slice(&u32le(&challenge, 20).unwrap().to_le_bytes());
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
            put_field(&mut token, 12 + i * 8, value);
        }
        (exchange, token)
    }

    #[test]
    fn smb_security_rejects_raw_and_wrong_spnego_stage() {
        let mut negotiate = vec![0u8; 32];
        negotiate[..8].copy_from_slice(NTLM);
        negotiate[8..12].copy_from_slice(&1u32.to_le_bytes());
        negotiate[12..16].copy_from_slice(&1u32.to_le_bytes());
        assert!(Exchange::start(&negotiate).is_err());
        assert!(Exchange::start(&reply(&negotiate)).is_err());
        let (exchange, token) = fixture(&[], &[0; 4], false);
        assert!(exchange.finish(&initial(&token), "correct").is_err());
    }

    #[test]
    fn smb_security_rejects_type3_payload_in_header() {
        let (exchange, mut token) = fixture(&[], &[0; 4], false);
        token[44..46].copy_from_slice(&2u16.to_le_bytes());
        token[46..48].copy_from_slice(&2u16.to_le_bytes());
        token[48..52].copy_from_slice(&16u32.to_le_bytes());
        assert!(exchange.finish(&reply(&token), "correct").is_err());
    }

    #[test]
    fn smb_security_rejects_overlapping_type3_payloads() {
        let (exchange, mut token) = fixture(&[], &[0; 4], false);
        let domain = u32le(&token, 32).unwrap();
        token[48..52].copy_from_slice(&domain.to_le_bytes());
        assert!(exchange.finish(&reply(&token), "correct").is_err());
    }

    #[test]
    fn smb_security_rejects_duplicate_av_flags() {
        let mut extra = Vec::new();
        av(&mut extra, 6, &[0; 4]);
        av(&mut extra, 6, &[0; 4]);
        let (exchange, token) = fixture(&extra, &[0; 4], false);
        assert!(exchange.finish(&reply(&token), "correct").is_err());
    }

    #[test]
    fn smb_security_rejects_invalid_blob_tail() {
        let (exchange, token) = fixture(&[], &[0, 0, 0, 1], false);
        assert!(exchange.finish(&reply(&token), "correct").is_err());
    }

    #[test]
    fn smb_security_rejects_mismatched_timestamp() {
        let (exchange, token) = fixture(&[], &[0; 4], true);
        assert!(exchange.finish(&reply(&token), "correct").is_err());
    }

    #[test]
    fn smb_security_rejects_changed_negotiated_flags() {
        let (exchange, mut token) = fixture(&[], &[0; 4], false);
        let flags = u32le(&token, 60).unwrap() & !0x0008_0000;
        token[60..64].copy_from_slice(&flags.to_le_bytes());
        assert!(exchange.finish(&reply(&token), "correct").is_err());
    }

    #[test]
    fn challenge_advertises_server_supplied_target_info() {
        let mut negotiate = vec![0u8; 32];
        negotiate[..8].copy_from_slice(NTLM);
        negotiate[8..12].copy_from_slice(&1u32.to_le_bytes());
        negotiate[12..16].copy_from_slice(&1u32.to_le_bytes());
        let (_, challenge) = Exchange::start(&initial(&negotiate)).unwrap();
        let challenge = unwrap_token(&challenge, false).unwrap();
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
            let (exchange, challenge) = Exchange::start(&initial(&negotiate)).unwrap();
            let challenge = unwrap_token(&challenge, false).unwrap();
            let flags = u32le(&challenge, 20).unwrap();
            let mut blob = vec![0u8; 28];
            blob[..2].copy_from_slice(&[1, 1]);
            blob[8..16].copy_from_slice(&exchange.timestamp.to_le_bytes());
            blob[16..24].copy_from_slice(b"client12");
            let attrs = field(&challenge, 40).unwrap();
            blob.extend_from_slice(&attrs[..attrs.len() - 4]);
            av(&mut blob, 6, &2u32.to_le_bytes());
            blob.extend_from_slice(&[0; 4]);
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
            let result = exchange.finish(&reply(&packet), "correct");
            if password == "correct" && !tamper {
                assert_eq!(result.unwrap().0, hmac_md5(&key, &proof));
            } else {
                assert!(result.is_err());
            }
        }
    }

    #[test]
    fn expired_challenge_cannot_authenticate() {
        let (valid, token) = fixture(&[], &[0; 4], false);
        assert!(valid.finish(&reply(&token), "correct").is_ok());
        let (mut expired, token) = fixture(&[], &[0; 4], false);
        expired.started = expired
            .started
            .checked_sub(Duration::from_secs(11))
            .unwrap();
        assert!(expired.finish(&reply(&token), "correct").is_err());
    }
}

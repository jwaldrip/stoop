//! The managed relay is the last process allowed to see a plaintext pass object.
//! Only the address, not the plaintext content hash, identifies an output on the wire.

use crate::pass;
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305},
    rand::{SecureRandom, SystemRandom},
};

const PREFIX: &str = "stoopsk1_";
const MAGIC: &[u8; 12] = b"stoopsealed\x01";
const HEADER: usize = MAGIC.len() + 12;
pub(crate) const OVERHEAD: u64 = (HEADER + 16) as u64;
const BAD_KEY: &str = "invalid STOOP_SECRET_KEY";
const BAD_OBJECT: &str = "invalid sealed pass object";

pub(crate) fn new_key() -> Result<String, String> {
    let mut bytes = [0; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "cannot generate a pass service key")?;
    Ok(format!("{PREFIX}{}", pass::encode_chunk(&bytes)))
}

// Do not derive Debug or Serialize: none of these keys belong in the protocol.
pub(crate) struct Key {
    index: [u8; 32],
    address: [u8; 32],
    encryption: [u8; 32],
}

impl Key {
    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        let encoded = value
            .strip_prefix(PREFIX)
            .filter(|s| s.len() == 43)
            .ok_or(BAD_KEY)?;
        // The shared decoder rejects padding and noncanonical trailing bits.
        let bytes = pass::decode_chunk(encoded).map_err(|_| BAD_KEY)?;
        Ok(Self {
            index: blake3::derive_key("stoop managed v1 command index", &bytes),
            address: blake3::derive_key("stoop managed v1 object address", &bytes),
            encryption: blake3::derive_key("stoop managed v1 object encryption", &bytes),
        })
    }

    pub(crate) fn index(&self, command: &str) -> String {
        let id = blake3::keyed_hash(&self.index, command.as_bytes());
        format!("sk1-{}", id.to_hex())
    }

    fn object_id(&self, hash: &str) -> Result<blake3::Hash, String> {
        if hash.len() != 64
            || !hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(BAD_OBJECT.into());
        }
        Ok(blake3::keyed_hash(&self.address, hash.as_bytes()))
    }

    pub(crate) fn address(&self, hash: &str) -> Result<String, String> {
        Ok(self.object_id(hash)?.to_hex().to_string())
    }

    fn cipher(
        &self,
        hash: &str,
        nonce: [u8; 12],
    ) -> Result<(LessSafeKey, Aad<[u8; HEADER + 32]>), String> {
        let mut aad = [0; HEADER + 32];
        aad[..MAGIC.len()].copy_from_slice(MAGIC);
        aad[MAGIC.len()..HEADER].copy_from_slice(&nonce);
        aad[HEADER..].copy_from_slice(self.object_id(hash)?.as_bytes());
        let material = blake3::keyed_hash(&self.encryption, hash.as_bytes());
        let key =
            UnboundKey::new(&CHACHA20_POLY1305, material.as_bytes()).map_err(|_| BAD_OBJECT)?;
        Ok((LessSafeKey::new(key), Aad::from(aad)))
    }

    pub(crate) fn seal(&self, hash: &str, mut plaintext: Vec<u8>) -> Result<Vec<u8>, String> {
        if plaintext.len() as u64 > pass::MAX_BLOB_SIZE - OVERHEAD
            || blake3::hash(&plaintext).to_hex().as_str() != hash
        {
            return Err(BAD_OBJECT.into());
        }
        let mut nonce = [0; 12];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| "cannot generate a pass object nonce")?;
        let (cipher, aad) = self.cipher(hash, nonce)?;
        let tag = cipher
            .seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), aad, &mut plaintext)
            .map_err(|_| BAD_OBJECT)?;
        let len = plaintext.len();
        plaintext.reserve_exact(OVERHEAD as usize);
        plaintext.resize(len + HEADER, 0);
        plaintext.copy_within(..len, HEADER);
        plaintext[..MAGIC.len()].copy_from_slice(MAGIC);
        plaintext[MAGIC.len()..HEADER].copy_from_slice(&nonce);
        plaintext.extend_from_slice(tag.as_ref());
        Ok(plaintext)
    }

    pub(crate) fn open(&self, hash: &str, mut sealed: Vec<u8>) -> Result<Vec<u8>, String> {
        if !(OVERHEAD..=pass::MAX_BLOB_SIZE).contains(&(sealed.len() as u64))
            || !sealed.starts_with(MAGIC)
        {
            return Err(BAD_OBJECT.into());
        }
        let nonce = sealed[MAGIC.len()..HEADER]
            .try_into()
            .map_err(|_| BAD_OBJECT)?;
        let (cipher, aad) = self.cipher(hash, nonce)?;
        let bytes = cipher
            .open_within(
                Nonce::assume_unique_for_key(nonce),
                aad,
                &mut sealed,
                HEADER..,
            )
            .map_err(|_| BAD_OBJECT)?;
        if blake3::hash(bytes).to_hex().as_str() != hash {
            return Err(BAD_OBJECT.into());
        }
        let len = bytes.len();
        sealed.truncate(len);
        Ok(sealed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_runners_can_open_only_the_same_repositorys_object() {
        let secret = new_key().unwrap();
        let writer = Key::parse(&secret).unwrap();
        let reader = Key::parse(&secret).unwrap();
        let stranger = Key::parse(&new_key().unwrap()).unwrap();
        let raw = b"a private build log\0\xff\n";
        let hash = blake3::hash(raw).to_hex();
        assert_eq!(writer.index("test"), reader.index("test"));
        assert_ne!(writer.index("test"), stranger.index("test"));
        assert_eq!(writer.address(&hash), reader.address(&hash));
        assert_ne!(writer.address(&hash), stranger.address(&hash));
        assert_ne!(writer.address(&hash).unwrap(), hash.as_str());
        let blob = writer.seal(&hash, raw.to_vec()).unwrap();
        assert_eq!(blob.len(), raw.len() + OVERHEAD as usize);
        assert_ne!(blob, writer.seal(&hash, raw.to_vec()).unwrap());
        assert!(!blob.windows(raw.len()).any(|s| s == raw));
        assert!(stranger.open(&hash, blob.clone()).is_err());
        assert!(reader
            .open(&blake3::hash(b"different").to_hex(), blob.clone())
            .is_err());
        assert!(writer.seal(&hash, b"changed".to_vec()).is_err());
        for i in [0, MAGIC.len(), HEADER, blob.len() - 1] {
            let mut broken = blob.clone();
            broken[i] ^= 1;
            assert!(reader.open(&hash, broken).is_err());
        }
        assert!(reader.open(&hash, blob[..HEADER].to_vec()).is_err());
        assert!(reader.open(&hash, raw.to_vec()).is_err());
        assert_eq!(reader.open(&hash, blob).unwrap(), raw);
        let empty = blake3::hash(b"").to_hex();
        assert!(reader
            .open(&empty, writer.seal(&empty, vec![]).unwrap())
            .unwrap()
            .is_empty());
    }

    #[test]
    fn invalid_keys_never_fall_back_or_disclose_the_input() {
        let good = new_key().unwrap();
        for bad in [
            String::new(),
            good[1..].to_owned(),
            format!("{good}="),
            format!("{PREFIX}{}B", "A".repeat(42)),
        ] {
            assert_eq!(Key::parse(&bad).err().as_deref(), Some(BAD_KEY));
        }
    }
}

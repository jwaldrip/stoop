//! Signed passes: a developer records a command on their own machine, signs the
//! result and publishes it as a Git ref, so the CI planner can skip that command.
//! Publishing the ref takes push access, which is what trusts a record. The
//! signature binds it to the ref, the encryption binding to the repository, and
//! an optional policy on the default branch may narrow or add to the defaults.
use crate::pass;
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305},
    hkdf,
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
};
use x25519_dalek::{PublicKey, StaticSecret};

pub(crate) const POLICY_PATH: &str = ".stoop-passes.toml";
pub(crate) const MAX_POLICY: usize = 128 * 1024;
pub(crate) const REF_ROOT: &str = "refs/stoop-passes/";
/// Encrypted and unpacked bounds. Real compressed proofs are a few kilobytes.
pub(crate) const MAX_SEALED: usize = 1024 * 1024;
const MAX_PROOF: u64 = 16 * 1024 * 1024;
const MAX_STATEMENT: usize = 16 * 1024;
const SCHEMA: &str = "stoop.pass/2";
/// Separates a pass statement from a `stoop check` statement under the same key.
const SIGNATURE_DOMAIN: &[u8] = b"stoop signed pass v1\0";
const SEAL_MAGIC: &[u8; 12] = b"stooppass\x00\x00\x01";
const SEAL_HEADER: usize = SEAL_MAGIC.len() + 32 + 12;
const BILLION: u64 = 1_000_000_000;
pub(crate) const WEEK: u64 = 7 * 86_400;

/// The optional override file. Every key but `version` may be left out; without
/// the file every field takes its default.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Policy {
    version: u32,
    /// The repository a pass is for; the file may state it as a check.
    #[serde(default)]
    pub repository: String,
    /// Replaces the recipient CI publishes.
    #[serde(default)]
    recipient: Option<String>,
    #[serde(default)]
    max_age: Option<String>,
    /// Limits passes to the legs of this workflow.
    #[serde(default)]
    pub workflow: Option<String>,
    #[serde(default)]
    pub prepare: Prepare,
    /// When present, only these keys count, each for its legs; an empty table
    /// turns signed passes off. Absent, anyone who can push the record counts.
    #[serde(default)]
    pub signers: Option<BTreeMap<String, Signer>>,
    /// Tools checked as stated here instead of as read from the leg's job.
    #[serde(default)]
    pub tools: BTreeMap<String, Tool>,
    /// Legs another platform may prove with extra programs and without the
    /// platform name search, while the command matches.
    #[serde(default)]
    pub portable: BTreeMap<String, Portable>,
    /// Native packages a portable recording may also read: npm package name to
    /// the exact versions allowed.
    #[serde(default)]
    pub native: BTreeMap<String, Vec<String>>,
    /// Variables the runners set that the plan step does not see.
    #[serde(default)]
    pub runner_variables: BTreeSet<String>,
}

/// Commands the recorder runs in its clean clone before recording.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepare {
    #[serde(default)]
    pub inventory: Option<Vec<Vec<String>>>,
    #[serde(default)]
    pub setup: Option<Vec<Vec<String>>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Signer {
    pub key: String,
    pub legs: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Tool {
    pub version: Vec<String>,
    pub expect: String,
    /// How the leg's job installs that version before the command: a setup action
    /// from [`SETUP_ACTIONS`], or `run:<hash>` of the step that installs it.
    pub pin: String,
}

/// Setup actions whose version input states what they install: tool, action, input.
pub(crate) const SETUP_ACTIONS: &[(&str, &str, &str)] = &[
    ("bun", "oven-sh/setup-bun", "bun-version"),
    ("go", "actions/setup-go", "go-version"),
    ("node", "actions/setup-node", "node-version"),
    ("pnpm", "pnpm/action-setup", "version"),
    ("python", "actions/setup-python", "python-version"),
];

fn supported_pin(pin: &str) -> bool {
    pin.strip_prefix("run:").map_or_else(
        || SETUP_ACTIONS.iter().any(|(_, action, _)| *action == pin),
        |hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
    )
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Portable {
    /// The exact command text the planner runs.
    pub run: String,
    #[serde(default)]
    pub tools: Vec<String>,
    /// Programs the command starts, besides the listed tools.
    #[serde(default)]
    pub host_tools: Vec<String>,
    /// Why the result cannot depend on the platform.
    pub reason: String,
}

pub(crate) fn key_id(key: &[u8]) -> String {
    blake3::hash(key).to_hex()[..16].to_owned()
}

fn public_key(text: &str, prefix: &str) -> Option<[u8; 32]> {
    pass::decode_chunk(text.strip_prefix(prefix)?)
        .ok()?
        .try_into()
        .ok()
}

/// Standard base64 with padding, for an HTTP authorization header.
pub(crate) fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..4 {
            text.push(if i <= chunk.len() {
                ALPHABET[(n >> (18 - 6 * i)) as usize & 63] as char
            } else {
                '='
            });
        }
    }
    text
}

pub(crate) fn encode_key(prefix: &str, key: &[u8]) -> String {
    format!("{prefix}:{}", pass::encode_chunk(key))
}

fn name(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 64
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

impl Policy {
    /// The default branch's file, or the defaults when it has none.
    pub(crate) fn load(file: Option<&[u8]>, repository: &str) -> Result<Self, String> {
        match file {
            Some(bytes) => Self::parse(bytes, repository),
            None => Ok(Self {
                version: 1,
                repository: repository.to_owned(),
                ..Self::default()
            }),
        }
    }

    pub(crate) fn parse(bytes: &[u8], repository: &str) -> Result<Self, String> {
        if bytes.len() > MAX_POLICY {
            return Err("pass policy exceeds 128 KiB".into());
        }
        let text = std::str::from_utf8(bytes).map_err(|_| "pass policy must be UTF-8")?;
        let mut policy: Policy =
            toml::from_str(text).map_err(|e| format!("invalid {POLICY_PATH}: {}", e.message()))?;
        if policy.version != 1 {
            return Err("unsupported pass policy version".into());
        }
        if policy.repository.is_empty() {
            policy.repository = repository.to_owned();
        } else if policy.repository != repository {
            return Err("pass policy names another repository".into());
        }
        policy.max_age()?;
        if policy
            .recipient
            .as_deref()
            .is_some_and(|text| recipient_key(text).is_err())
        {
            return Err("pass policy needs an x25519: recipient".into());
        }
        let mut ids = std::collections::BTreeSet::new();
        for (signer, spec) in policy.signers.iter().flatten() {
            let key = public_key(&spec.key, "ed25519:")
                .ok_or_else(|| format!("signer {signer} needs an ed25519: public key"))?;
            if !name(signer) || spec.legs.is_empty() || !ids.insert(key_id(&key)) {
                return Err(format!("invalid or duplicate signer {signer}"));
            }
        }
        for (leg, portable) in &policy.portable {
            if portable.reason.trim().is_empty() || portable.run.trim().is_empty() {
                return Err(format!("portable leg {leg} needs its command and a reason"));
            }
            if let Some(tool) = portable
                .tools
                .iter()
                .find(|tool| !policy.tools.contains_key(*tool))
            {
                return Err(format!("portable leg {leg} names unknown tool {tool}"));
            }
        }
        for (package, versions) in &policy.native {
            if !package_name(package) || versions.is_empty() {
                return Err(format!(
                    "native {package} needs a package name and at least one version"
                ));
            }
            if let Some(version) = versions.iter().find(|version| !exact_version(version)) {
                return Err(format!(
                    "native {package}: {version} is not one exact version"
                ));
            }
        }
        if policy
            .tools
            .values()
            .any(|tool| tool.version.is_empty() || tool.expect.is_empty())
        {
            return Err("a pass tool needs version, expect and pin".into());
        }
        if let Some((tool, _)) = policy
            .tools
            .iter()
            .find(|(_, tool)| !supported_pin(&tool.pin))
        {
            return Err(format!(
                "tool {tool}: pin must name a setup action or be run:<hash> of the installing step"
            ));
        }
        Ok(policy)
    }

    pub(crate) fn max_age(&self) -> Result<u64, String> {
        let age = match &self.max_age {
            Some(text) => crate::run::parse_age(text)?,
            None => 3 * 86_400,
        };
        if !(3600..=WEEK).contains(&age) {
            return Err("pass policy max_age must be 1h to 7d".into());
        }
        Ok(age)
    }

    /// The allowed native packages as `name@version`, the form a statement carries.
    pub(crate) fn native_packages(&self) -> Vec<String> {
        self.native
            .iter()
            .flat_map(|(package, versions)| {
                versions
                    .iter()
                    .map(move |version| format!("{package}@{version}"))
            })
            .collect()
    }

    /// The recipient a pass must name: the file's, else the one CI's relay uses.
    pub(crate) fn recipient<'a>(&'a self, ci: &'a str) -> &'a str {
        self.recipient.as_deref().unwrap_or(ci)
    }

    pub(crate) fn pinned_recipient(&self) -> Option<&str> {
        self.recipient.as_deref()
    }

    /// The listed signers by key id, with their names and leg patterns. `None`
    /// when the file lists none, so every key counts.
    pub(crate) fn listed(&self) -> Option<BTreeMap<String, (&str, &[String])>> {
        Some(
            self.signers
                .as_ref()?
                .iter()
                .filter_map(|(signer, spec)| {
                    let key = public_key(&spec.key, "ed25519:")?;
                    Some((key_id(&key), (signer.as_str(), spec.legs.as_slice())))
                })
                .collect(),
        )
    }

    pub(crate) fn trusts(&self, signer: &str, leg: &str) -> bool {
        self.listed().is_none_or(|listed| {
            listed
                .get(signer)
                .is_some_and(|(_, legs)| leg_matches(legs, leg))
        })
    }

    /// The name reports give a signer: the file's, else the key id.
    pub(crate) fn signer_name<'a>(&'a self, signer: &'a str) -> &'a str {
        self.listed()
            .and_then(|listed| listed.get(signer).map(|(name, _)| *name))
            .unwrap_or(signer)
    }
}

pub(crate) fn recipient_key(text: &str) -> Result<[u8; 32], String> {
    public_key(text, "x25519:").ok_or_else(|| "not an x25519: recipient".into())
}

/// `name` or `@scope/name`, as npm spells a package.
fn package_name(text: &str) -> bool {
    let part = |part: &str| name(part) && !part.starts_with('.');
    match text.strip_prefix('@') {
        Some(scoped) => scoped
            .split_once('/')
            .is_some_and(|(scope, rest)| part(scope) && part(rest)),
        None => part(text),
    }
}

/// A single version such as `1.2.3` or `1.2.3-rc.1`, not a range.
fn exact_version(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_digit())
        && text.len() <= 64
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
}

/// A leg pattern is exact, or ends in `*`.
pub(crate) fn leg_matches(patterns: &[String], leg: &str) -> bool {
    patterns
        .iter()
        .any(|pattern| match pattern.strip_suffix('*') {
            Some(prefix) => leg.starts_with(prefix),
            None => pattern == leg,
        })
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Statement {
    pub schema: String,
    pub repository: String,
    /// Path of the workflow whose leg was recorded.
    pub workflow: String,
    pub recipient: String,
    /// The signing key, `ed25519:...`.
    pub public_key: String,
    /// Its key id.
    pub signer: String,
    /// `job/leg`.
    pub leg: String,
    /// The planner's command key.
    pub key: String,
    /// The planner's job environment digest.
    pub environment: String,
    pub os: String,
    pub arch: String,
    /// The portable guard version it was recorded under, when it was, so that
    /// another platform may use it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guards: Option<u32>,
    /// Versions the leg's tools printed on the recording machine.
    pub tools: BTreeMap<String, String>,
    /// `name@version` of each native package the recording read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub native: Vec<String>,
    pub proof_version: u32,
    pub proof_blake3: String,
    pub commit: String,
    pub started_ns: u64,
    pub finished_ns: u64,
    pub passed: bool,
}

impl Statement {
    /// How long the recording run took on its machine.
    pub(crate) fn wall_ns(&self) -> u64 {
        self.finished_ns.saturating_sub(self.started_ns)
    }

    pub(crate) fn schema() -> String {
        SCHEMA.into()
    }
}

/// Sign the statement and pack it with the compressed proof. A failure carries none.
pub(crate) fn sign(
    statement: &Statement,
    proof: &[u8],
    key: &Ed25519KeyPair,
) -> Result<(String, Vec<u8>), String> {
    if statement.signer != key_id(key.public_key().as_ref())
        || statement.proof_blake3 != blake3::hash(proof).to_hex().as_str()
    {
        return Err("pass statement does not match its key or proof".into());
    }
    let json = serde_json::to_vec(statement).map_err(|_| "cannot encode pass statement")?;
    if json.len() > MAX_STATEMENT || proof.len() as u64 > MAX_PROOF {
        return Err("pass record is too large".into());
    }
    let signature = key.sign(&[SIGNATURE_DOMAIN, &json].concat());
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&(json.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&json);
    bytes.extend_from_slice(signature.as_ref());
    let mut encoder = flate2::write::GzEncoder::new(&mut bytes, flate2::Compression::best());
    encoder
        .write_all(proof)
        .and_then(|()| encoder.finish().map(drop))
        .map_err(|_| "cannot compress proof")?;
    Ok((ref_name(statement, signature.as_ref()), bytes))
}

fn ref_name(statement: &Statement, signature: &[u8]) -> String {
    format!(
        "{REF_ROOT}{}/{}/{}-{}",
        statement.signer,
        statement.key,
        statement.finished_ns / BILLION,
        &blake3::hash(signature).to_hex()[..16]
    )
}

/// Verify a decrypted record against its own key and the ref that named it.
pub(crate) fn verify(plaintext: &[u8], reference: &str) -> Result<(Statement, Vec<u8>), String> {
    let bad = || "malformed pass record".to_string();
    let length =
        u32::from_be_bytes(plaintext.get(..4).ok_or_else(bad)?.try_into().unwrap()) as usize;
    if length > MAX_STATEMENT || plaintext.len() < 4 + length + 64 {
        return Err(bad());
    }
    let (json, rest) = plaintext[4..].split_at(length);
    let (signature, compressed) = rest.split_at(64);
    let statement: Statement =
        serde_json::from_slice(json).map_err(|_| "invalid signed pass statement")?;
    let key = public_key(&statement.public_key, "ed25519:").ok_or_else(bad)?;
    UnparsedPublicKey::new(&ED25519, key)
        .verify(&[SIGNATURE_DOMAIN, json].concat(), signature)
        .map_err(|_| "invalid pass signature")?;
    if statement.schema != SCHEMA
        || statement.signer != key_id(&key)
        || reference != ref_name(&statement, signature)
    {
        return Err("signed pass does not match its ref or signer".into());
    }
    let mut proof = Vec::new();
    flate2::read::GzDecoder::new(compressed)
        .take(MAX_PROOF + 1)
        .read_to_end(&mut proof)
        .map_err(|_| bad())?;
    if proof.len() as u64 > MAX_PROOF
        || statement.proof_blake3 != blake3::hash(&proof).to_hex().as_str()
    {
        return Err("signed pass proof differs from its statement".into());
    }
    Ok((statement, proof))
}

/// The recipient secret comes from the pass service key, which only the relay holds.
pub(crate) fn recipient_secret(service_key: &[u8]) -> [u8; 32] {
    blake3::derive_key("stoop signed pass v1 recipient", service_key)
}

pub(crate) fn recipient_public(secret: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*secret)).to_bytes()
}

struct KeyLength;
impl hkdf::KeyType for KeyLength {
    fn len(&self) -> usize {
        32
    }
}

fn cipher(shared: &[u8; 32], ephemeral: &[u8; 32], recipient: &[u8; 32]) -> Option<LessSafeKey> {
    let mut key = [0; 32];
    hkdf::Salt::new(
        hkdf::HKDF_SHA256,
        &[ephemeral.as_slice(), recipient].concat(),
    )
    .extract(shared)
    .expand(&[b"stoop signed pass v1"], KeyLength)
    .ok()?
    .fill(&mut key)
    .ok()?;
    Some(LessSafeKey::new(
        UnboundKey::new(&CHACHA20_POLY1305, &key).ok()?,
    ))
}

fn associated(repository: &str, reference: &str) -> Aad<Vec<u8>> {
    Aad::from([repository.as_bytes(), b"\0", reference.as_bytes()].concat())
}

/// Encrypt to the CI recipient, bound to the repository and ref that will carry it.
pub(crate) fn seal(
    recipient: &[u8; 32],
    repository: &str,
    reference: &str,
    mut plaintext: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let random = SystemRandom::new();
    let mut secret = [0; 32];
    let mut nonce = [0; 12];
    random
        .fill(&mut secret)
        .and_then(|()| random.fill(&mut nonce))
        .map_err(|_| "cannot generate pass encryption randomness")?;
    let secret = StaticSecret::from(secret);
    let ephemeral = PublicKey::from(&secret).to_bytes();
    let shared = secret.diffie_hellman(&PublicKey::from(*recipient));
    if !shared.was_contributory() {
        return Err("invalid pass recipient".into());
    }
    cipher(shared.as_bytes(), &ephemeral, recipient)
        .ok_or("cannot encrypt pass record")?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            associated(repository, reference),
            &mut plaintext,
        )
        .map_err(|_| "cannot encrypt pass record")?;
    let mut sealed = Vec::with_capacity(SEAL_HEADER + plaintext.len());
    sealed.extend_from_slice(SEAL_MAGIC);
    sealed.extend_from_slice(&ephemeral);
    sealed.extend_from_slice(&nonce);
    sealed.append(&mut plaintext);
    if sealed.len() > MAX_SEALED {
        return Err("pass record exceeds 1 MiB".into());
    }
    Ok(sealed)
}

pub(crate) fn open(
    secret: &[u8; 32],
    repository: &str,
    reference: &str,
    mut sealed: Vec<u8>,
) -> Result<Vec<u8>, String> {
    const BAD: &str = "cannot decrypt pass record";
    if sealed.len() > MAX_SEALED || sealed.len() < SEAL_HEADER || !sealed.starts_with(SEAL_MAGIC) {
        return Err(BAD.into());
    }
    let ephemeral: [u8; 32] = sealed[12..44].try_into().unwrap();
    let nonce: [u8; 12] = sealed[44..SEAL_HEADER].try_into().unwrap();
    let secret = StaticSecret::from(*secret);
    let recipient = PublicKey::from(&secret).to_bytes();
    let shared = secret.diffie_hellman(&PublicKey::from(ephemeral));
    if !shared.was_contributory() {
        return Err(BAD.into());
    }
    sealed.drain(..SEAL_HEADER);
    let length = cipher(shared.as_bytes(), &ephemeral, &recipient)
        .ok_or(BAD)?
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            associated(repository, reference),
            &mut sealed,
        )
        .map_err(|_| BAD)?
        .len();
    sealed.truncate(length);
    Ok(sealed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> Ed25519KeyPair {
        let der = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(der.as_ref()).unwrap()
    }

    fn statement(key: &Ed25519KeyPair, proof: &[u8]) -> Statement {
        Statement {
            schema: Statement::schema(),
            repository: "owner/repo".into(),
            workflow: ".github/workflows/ci.yml".into(),
            recipient: "x25519:key".into(),
            public_key: encode_key("ed25519", key.public_key().as_ref()),
            signer: key_id(key.public_key().as_ref()),
            leg: "test/unit".into(),
            key: "sh-0123456789abcdef0123".into(),
            environment: "je-1".into(),
            os: "macos".into(),
            arch: "aarch64".into(),
            guards: Some(1),
            tools: BTreeMap::new(),
            native: Vec::new(),
            proof_version: 1,
            proof_blake3: blake3::hash(proof).to_hex().to_string(),
            commit: "c".repeat(40),
            started_ns: BILLION,
            finished_ns: 2 * BILLION,
            passed: true,
        }
    }

    #[test]
    fn a_record_round_trips_and_every_binding_is_enforced() {
        let signer = key();
        let secret = recipient_secret(b"service key");
        let recipient = recipient_public(&secret);
        let proof = br#"{"v":1}"#;
        let (reference, plaintext) = sign(&statement(&signer, proof), proof, &signer).unwrap();
        let sealed = seal(&recipient, "owner/repo", &reference, plaintext.clone()).unwrap();
        let opened = open(&secret, "owner/repo", &reference, sealed.clone()).unwrap();
        let (read, body) = verify(&opened, &reference).unwrap();
        assert_eq!(
            (read.leg.as_str(), body.as_slice()),
            ("test/unit", &proof[..])
        );

        let mut changed = sealed.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(open(&secret, "owner/repo", &reference, changed).is_err());
        assert!(open(&secret, "other/repo", &reference, sealed.clone()).is_err());
        assert!(open(&secret, "owner/repo", "refs/stoop-passes/x", sealed.clone()).is_err());
        assert!(open(
            &recipient_secret(b"other"),
            "owner/repo",
            &reference,
            sealed
        )
        .is_err());

        // Another key's signature does not verify under the key the statement names.
        let length = u32::from_be_bytes(plaintext[..4].try_into().unwrap()) as usize;
        let mut resigned = plaintext.clone();
        resigned[4 + length..4 + length + 64].copy_from_slice(
            key()
                .sign(&[SIGNATURE_DOMAIN, &plaintext[4..4 + length]].concat())
                .as_ref(),
        );
        assert!(verify(&resigned, &reference).is_err());
        assert!(verify(&plaintext, "refs/stoop-passes/a/b/1-2").is_err());
        let mut forged = plaintext.clone();
        forged[10] ^= 1;
        assert!(verify(&forged, &reference).is_err());

        // A signature over the bare statement, as `stoop check` makes, is not a pass.
        let mut undomained = plaintext.clone();
        undomained[4 + length..4 + length + 64]
            .copy_from_slice(signer.sign(&plaintext[4..4 + length]).as_ref());
        assert!(verify(&undomained, &reference).is_err());
    }

    #[test]
    fn without_a_file_every_key_counts_and_a_listed_file_narrows() {
        let id = key_id(&[2; 32]);
        let open = Policy::load(None, "owner/repo").unwrap();
        assert!(open.trusts(&id, "test/unit"));
        assert_eq!(open.recipient("x25519:ci"), "x25519:ci");
        assert_eq!(open.signer_name(&id), id);
        let off = Policy::parse(b"version=1\n[signers]\n", "owner/repo").unwrap();
        assert!(!off.trusts(&id, "test/unit"));
        let narrow = Policy::parse(
            format!(
                "version=1\n[signers.dev]\nkey='{}'\nlegs=['test/*']\n",
                encode_key("ed25519", &[2; 32])
            )
            .as_bytes(),
            "owner/repo",
        )
        .unwrap();
        assert!(narrow.trusts(&id, "test/unit"));
        assert!(!narrow.trusts(&id, "lint/unit"));
        assert!(!narrow.trusts(&key_id(&[3; 32]), "test/unit"));
        assert_eq!(narrow.signer_name(&id), "dev");
    }

    #[test]
    fn policy_refuses_loose_trust() {
        let signer = key();
        let base = format!(
            "version=1\nrepository='owner/repo'\nrecipient='{}'\nworkflow='.github/workflows/ci.yml'\n[signers.dev]\nkey='{}'\nlegs=['test/*']\n",
            encode_key("x25519", &[7; 32]),
            encode_key("ed25519", signer.public_key().as_ref()),
        );
        let parse = |text: &str| Policy::parse(text.as_bytes(), "owner/repo");
        let policy = parse(&base).unwrap();
        let dev = &policy.signers.as_ref().unwrap()["dev"];
        assert!(leg_matches(&dev.legs, "test/unit"));
        assert!(!leg_matches(&dev.legs, "lint/unit"));
        assert!(Policy::parse(base.as_bytes(), "owner/other").is_err());
        let native = parse(&format!(
            "{base}[native]\n'@esbuild/linux-x64'=['0.28.1', '0.23.1']\nesbuild=['0.28.1-rc.1']\n"
        ))
        .unwrap();
        assert_eq!(
            native.native_packages(),
            [
                "@esbuild/linux-x64@0.28.1",
                "@esbuild/linux-x64@0.23.1",
                "esbuild@0.28.1-rc.1"
            ]
        );
        for bad in [
            format!("{base}[native]\nesbuild=['^0.28.1']\n"),
            format!("{base}[native]\nesbuild=['0.28.1 || 1.0.0']\n"),
            format!("{base}[native]\nesbuild=['latest']\n"),
            format!("{base}[native]\nesbuild=[]\n"),
            format!("{base}[native]\n'@esbuild/*'=['0.28.1']\n"),
            format!("{base}[native]\n'../esbuild'=['0.28.1']\n"),
            base.replace("version=1", "version=2"),
            base.replace("ed25519:", "rsa:"),
            format!("max_age='30d'\n{base}"),
            format!("{base}extra=1\n"),
            format!("{base}[portable.'test/unit']\nrun='x'\ntools=['node']\nreason='r'\n"),
            format!("{base}[portable.'test/unit']\nrun='x'\nreason=' '\n"),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
    }
}

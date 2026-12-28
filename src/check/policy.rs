use crate::{pass, run};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const MAX_POLICY: usize = 128 * 1024;
const WEEK: u64 = 7 * 86_400;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    version: u32,
    repository: String,
    checks: BTreeMap<String, Spec>,
    #[serde(default)]
    signers: BTreeMap<String, Signer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Signer {
    key: String,
    checks: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Spec {
    pub image: String,
    pub platform: String,
    pub run: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub network: bool,
    #[serde(default = "default_memory")]
    pub memory: String,
    #[serde(default)]
    pub outputs: Vec<String>,
    // Retention is a decision for today's trusted branch, not the producer.
    #[serde(default, skip_serializing)]
    max_age: Option<String>,
}

fn default_memory() -> String {
    "4G".into()
}

pub(super) struct Check {
    pub repository: String,
    pub name: String,
    pub spec: Spec,
    pub max_age: u64,
    pub keys: BTreeMap<String, [u8; 32]>,
}

pub(super) fn key_id(key: &[u8]) -> String {
    blake3::hash(key).to_hex()[..16].to_owned()
}

pub(super) fn valid_name(name: &str) -> bool {
    name.len() <= 64
        && name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

fn valid_image(image: &str) -> bool {
    let Some((name, digest)) = image.split_once("@sha256:") else {
        return false;
    };
    name.len() <= 255
        && name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .split('/')
            .all(|part| !part.is_empty() && !matches!(part, "." | ".."))
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"./:_-".contains(&c))
        && digest.len() == 64
        && digest
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

impl Spec {
    fn validate(&self) -> Result<u64, String> {
        if !valid_image(&self.image) {
            return Err("pin image by its full @sha256: digest".into());
        }
        if !matches!(self.platform.as_str(), "linux/amd64" | "linux/arm64") {
            return Err("platform must be linux/amd64 or linux/arm64".into());
        }
        if self.run.first().is_none_or(String::is_empty)
            || self.run.iter().any(|s| s.contains('\0'))
        {
            return Err("run must be a nonempty argument vector without NUL bytes".into());
        }
        if !self.memory.strip_suffix(['M', 'G']).is_some_and(|n| {
            n.bytes().all(|b| b.is_ascii_digit()) && n.parse::<u32>().is_ok_and(|n| n > 0)
        }) {
            return Err("memory must be a positive integer followed by M or G".into());
        }
        for (key, value) in &self.env {
            if key.is_empty()
                || key.as_bytes()[0].is_ascii_digit()
                || !key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                || key.starts_with("STOOP_")
                || matches!(key.as_str(), "HOME" | "TAR_OPTIONS" | "BASH_ENV" | "ENV")
                || value.contains('\0')
            {
                return Err("invalid or reserved environment variable".into());
            }
        }
        let mut roots = BTreeSet::new();
        for path in &self.outputs {
            if !super::outputs::valid_path(path)
                || path.starts_with('.')
                || !roots.insert(path.to_ascii_lowercase())
            {
                return Err("invalid or repeated output root".into());
            }
        }
        if roots.iter().any(|path| {
            path.match_indices('/')
                .any(|(i, _)| roots.contains(&path[..i]))
        }) {
            return Err("overlapping output roots".into());
        }
        let age = self
            .max_age
            .as_deref()
            .map(run::parse_age)
            .transpose()?
            .unwrap_or(WEEK);
        if !(1..=WEEK).contains(&age) {
            return Err("max_age must be between 1s and 7d".into());
        }
        Ok(age)
    }
}

impl Check {
    pub fn parse(bytes: &[u8], name: &str) -> Result<Self, String> {
        if bytes.len() > MAX_POLICY {
            return Err("check policy exceeds 128 KiB".into());
        }
        let text = std::str::from_utf8(bytes).map_err(|_| "check policy must be UTF-8")?;
        let mut policy: Policy = toml::from_str(text)
            .map_err(|e| format!("invalid .stoop-checks.toml: {}", e.message()))?;
        if policy.version != 1
            || policy.repository.is_empty()
            || policy.repository.len() > 255
            || !policy
                .repository
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-._/:".contains(&c))
        {
            return Err("expected version = 1 and an explicit repository ID".into());
        }
        if !valid_name(name) || !policy.checks.keys().all(|id| valid_name(id)) {
            return Err("invalid check name".into());
        }
        let mut keys = BTreeMap::new();
        for signer in policy.signers.values() {
            if signer.checks.is_empty()
                || signer.checks.iter().any(|n| !policy.checks.contains_key(n))
            {
                return Err("signer must name existing checks".into());
            }
            let key: [u8; 32] = signer
                .key
                .strip_prefix("ed25519:")
                .and_then(|s| pass::decode_chunk(s).ok())
                .and_then(|v| v.try_into().ok())
                .ok_or("expected an Ed25519 public key")?;
            if signer.checks.iter().any(|n| n == name) && keys.insert(key_id(&key), key).is_some() {
                return Err("ambiguous signing key".into());
            }
        }
        let spec = policy
            .checks
            .remove(name)
            .ok_or_else(|| format!("no check named {name}"))?;
        let max_age = spec.validate()?;
        Ok(Self {
            repository: policy.repository,
            name: name.to_owned(),
            spec,
            max_age,
            keys,
        })
    }

    pub fn identity(&self) -> String {
        let bytes = serde_json::to_vec(&(&self.repository, &self.name, &self.spec))
            .expect("serializable check");
        blake3::hash(&bytes).to_hex().to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_rejects_loose_definitions() {
        let base = format!("version=1\nrepository='test/repo'\n[checks.test]\nimage='registry/image@sha256:{}'\nplatform='linux/arm64'\nrun=['true']\n", "a".repeat(64));
        let parse = |s: &str| Check::parse(s.as_bytes(), "test");
        let good = parse(&base).unwrap();
        assert_eq!(
            good.identity(),
            parse(&(base.clone() + "max_age='30s'")).unwrap().identity()
        );
        assert_ne!(
            good.identity(),
            parse(&(base.clone() + "network=true")).unwrap().identity()
        );
        for (change, error) in [
            ("env={HOME='bad'}", "reserved"),
            ("outputs=['../x']", "invalid"),
            ("outputs=['out','Out/app']", "overlapping"),
            ("max_age='0'", "max_age"),
            ("max_age='8d'", "max_age"),
            ("memry='2G'", "unknown field"),
            ("[signers.a]\nchecks=['other']\nkey='a'", "existing checks"),
        ] {
            let message = parse(&(base.clone() + change)).err().unwrap();
            assert!(message.contains(error), "{change}: {message}");
        }
        assert!(parse(&base.replace("@sha256:", ":"))
            .err()
            .unwrap()
            .contains("pin image"));
    }
}

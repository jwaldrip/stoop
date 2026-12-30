//! Attested job records (decision D1, base spec 3.8).
//!
//! Recording: every published job record carries a GitHub OIDC token whose custom
//! audience is `stoop:<digest>`. The digest covers the job key and the whole record
//! except the token, so a changed field, a record moved to another job, or a token
//! replayed from another record all fail the audience check.
//!
//! Planning: [`Verifier`] accepts a record only when its token verifies against
//! GitHub's published keys and every claim matches the record and the planned job.
//! Anything else is `unattested`, and the job runs.
//!
//! Key lifetime: GitHub documents no retention period for retired signing keys. A
//! record whose key has left the JWKS is `unattested`, so the job runs once and
//! publishes a new record. Issuance time is bounded by the planning ceiling; key
//! retirement can make a record unusable earlier. The JWKS is cached per verifier.

use crate::job::JobRecord;
use crate::plan::spec::{Code, JobSpec, RecordCheck};
use crate::run;
use crate::sys::Stored;
use ring::signature;
use serde_json::Value;
use std::cell::OnceCell;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

pub const ISSUER: &str = "https://token.actions.githubusercontent.com";
pub const JWKS_URL: &str = "https://token.actions.githubusercontent.com/.well-known/jwks";
/// Larger tokens and key sets are refused before they are parsed.
const MAX_TOKEN: usize = 16 * 1024;
const MAX_RESPONSE: &str = "262144";
const MALFORMED: &str = "token is malformed";
const NO_ATTESTATION: &str = "record has no attestation";
/// Events whose runs run on the branch they report. Pull request events run on a
/// merge commit, and pull_request_target runs with the base branch's write access.
pub const TRUSTED_EVENTS: [&str; 3] = ["push", "schedule", "workflow_dispatch"];

const PROTECTION_REASON: &str = "branch is not protected";
const MISSING_REF_REASON: &str = "token has no ref";
const REF_PREFIX: &str = "ref ";
const REF_SUFFIX: &str = " is not a trusted branch";
const MISSING_EVENT_REASON: &str = "token has no event name";
const EVENT_PREFIX: &str = "event ";
const EVENT_SUFFIX: &str = " may not publish job records";
const ATTESTATION_FIX: &str = "Grant `id-token: write` to the job that records.";
const PROTECTION_FIX: &str = "Protect the default branch with a ruleset or branch protection.";
const BRANCH_FIX: &str = "Only records from the default branch are used.";
const EVENT_FIX: &str = "Only push, schedule and workflow_dispatch runs are used.";

fn check_protected(claims: &Value) -> Result<(), String> {
    if claims.get("ref_protected").and_then(Value::as_str) != Some("true") {
        return Err(PROTECTION_REASON.into());
    }
    Ok(())
}

fn check_ref(claims: &Value, allowed: impl FnOnce(&str) -> bool) -> Result<&str, String> {
    let git_ref = claims
        .get("ref")
        .and_then(Value::as_str)
        .ok_or(MISSING_REF_REASON)?;
    if !allowed(git_ref) {
        return Err(format!("{REF_PREFIX}{git_ref}{REF_SUFFIX}"));
    }
    Ok(git_ref)
}

fn check_event(claims: &Value, allowed: impl FnOnce(&str) -> bool) -> Result<(), String> {
    let event = claims
        .get("event_name")
        .and_then(Value::as_str)
        .ok_or(MISSING_EVENT_REASON)?;
    if !allowed(event) {
        return Err(format!("{EVENT_PREFIX}{event}{EVENT_SUFFIX}"));
    }
    Ok(())
}

pub(crate) fn refusal_fix(reason: &str) -> Option<&'static str> {
    if reason == NO_ATTESTATION {
        Some(ATTESTATION_FIX)
    } else if reason == PROTECTION_REASON {
        Some(PROTECTION_FIX)
    } else if reason == MISSING_REF_REASON
        || (reason.starts_with(REF_PREFIX) && reason.ends_with(REF_SUFFIX))
    {
        Some(BRANCH_FIX)
    } else if reason == MISSING_EVENT_REASON
        || (reason.starts_with(EVENT_PREFIX) && reason.ends_with(EVENT_SUFFIX))
    {
        Some(EVENT_FIX)
    } else {
        None
    }
}

/// A token's claims are not verified at publication, and even escaped values may be secrets.
#[cfg_attr(windows, allow(dead_code))] // Job publication is Unix-only.
fn diagnostic_value(value: &str) -> &str {
    if value.len() <= 256
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/'))
    {
        value
    } else {
        "[redacted]"
    }
}

#[cfg_attr(windows, allow(dead_code))] // Job publication is Unix-only.
fn emit_warning(message: &str) {
    let message = crate::plan::output::escape(message);
    eprintln!("{message}");
    if std::env::var_os("GITHUB_ACTIONS").is_some() {
        eprintln!("::warning::{message}");
    }
}

#[cfg_attr(windows, allow(dead_code))] // Job publication is Unix-only.
fn warn_refusal(reason: &str, fix: &str) {
    emit_warning(&format!(
        "stoop: sync: stoop plan will refuse this job record: {reason}. {fix}"
    ));
}

#[cfg_attr(windows, allow(dead_code))] // Job publication is Unix-only.
fn warn_unusable_record(claims: &Value) {
    let default_ref = run::env_str("GITHUB_EVENT_PATH")
        .and_then(|path| std::fs::read(path).ok())
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .and_then(|event| {
            event
                .pointer("/repository/default_branch")
                .and_then(Value::as_str)
                .filter(|branch| !branch.is_empty())
                .map(|branch| format!("refs/heads/{branch}"))
        });
    let token_ref = claims.get("ref").and_then(Value::as_str);
    let token_event = claims.get("event_name").and_then(Value::as_str);
    let runner_ref = run::env_str("GITHUB_REF");
    let runner_event = run::env_str("GITHUB_EVENT_NAME");
    let display_ref = runner_ref
        .as_deref()
        .map(diagnostic_value)
        .unwrap_or("[unavailable]");
    let display_event = runner_event
        .as_deref()
        .map(diagnostic_value)
        .unwrap_or("[unavailable]");
    if runner_ref
        .as_deref()
        .is_some_and(|value| token_ref != Some(value))
    {
        emit_warning(&format!(
            "stoop: sync: token ref differs from GITHUB_REF (GITHUB_REF: {display_ref})."
        ));
    }
    if runner_event
        .as_deref()
        .is_some_and(|value| token_event != Some(value))
    {
        emit_warning(&format!(
            "stoop: sync: token event differs from GITHUB_EVENT_NAME (GITHUB_EVENT_NAME: {display_event})."
        ));
    }
    if check_protected(claims).is_err() {
        warn_refusal(PROTECTION_REASON, PROTECTION_FIX);
    }
    let ref_check = check_ref(claims, |git_ref| match default_ref.as_deref() {
        Some(expected) => git_ref == expected,
        None => git_ref
            .strip_prefix("refs/heads/")
            .is_some_and(|branch| !branch.is_empty()),
    });
    match ref_check {
        Err(_) => match token_ref {
            None => warn_refusal(MISSING_REF_REASON, BRANCH_FIX),
            Some(git_ref) if git_ref.strip_prefix("refs/heads/").is_some_and(|branch| !branch.is_empty()) && default_ref.is_some() => {
                emit_warning(&format!(
                    "stoop: sync: the token indicates the record was made on a branch that was not this repository's default branch in this run; a planner that sees the same default branch refuses it. GITHUB_REF: {display_ref}. {BRANCH_FIX}"
                ));
            }
            Some(_) => warn_refusal(&format!("token ref is not a branch (GITHUB_REF: {display_ref})"), BRANCH_FIX),
        },
        Ok(_) if default_ref.is_none() => emit_warning(&format!(
            "stoop: sync: stoop cannot tell whether records from this branch will be used because this repository's default branch is unavailable. GITHUB_REF: {display_ref}. {BRANCH_FIX}"
        )),
        Ok(_) => {}
    }
    if check_event(claims, |event| TRUSTED_EVENTS.contains(&event)).is_err() {
        match token_event {
            None => warn_refusal(MISSING_EVENT_REASON, EVENT_FIX),
            Some(_) => warn_refusal(
                &format!("token event is not trusted (GITHUB_EVENT_NAME: {display_event})"),
                EVENT_FIX,
            ),
        }
    }
}

/// `r-` plus 32 hex characters: blake3 over the job key, a NUL byte and the record's
/// JSON without its `attest` field. serde_json sorts object keys, so the bytes do not
/// depend on field order.
pub fn digest(job_key: &str, record: &JobRecord) -> Result<String, String> {
    let mut value = serde_json::to_value(record).map_err(|e| e.to_string())?;
    if let Value::Object(fields) = &mut value {
        fields.remove("attest");
    }
    let bytes = serde_json::to_vec(&value).map_err(|e| e.to_string())?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(job_key.as_bytes());
    hasher.update(&[0]);
    hasher.update(&bytes);
    Ok(format!("r-{}", &hasher.finalize().to_hex()[..32]))
}

/// The custom audience a token for this record must carry.
pub fn audience(job_key: &str, record: &JobRecord) -> Result<String, String> {
    Ok(format!("stoop:{}", digest(job_key, record)?))
}

/// Recording side, called when a record is published. The token comes from the runner's
/// OIDC endpoint. Without one the record is published unattested, which planning refuses,
/// so a missing token never fails the step.
#[cfg_attr(windows, allow(dead_code))] // Job publication is Unix-only.
pub fn mint(job_key: &str, record: &JobRecord) -> Option<String> {
    // A job without `id-token: write` has no request URL. That is the normal case for a
    // job that does not attest, so it says nothing on every publication.
    run::id_token_string("ACTIONS_ID_TOKEN_REQUEST_URL")?;
    match audience(job_key, record).and_then(|audience| mint_token(&audience)) {
        Ok((token, claims)) => {
            warn_unusable_record(&claims);
            Some(token)
        }
        Err(reason) => {
            warn_unattested(&reason);
            None
        }
    }
}

#[cfg_attr(windows, allow(dead_code))] // Job publication is Unix-only.
fn warn_unattested(reason: &str) {
    emit_warning(&format!("stoop: sync: job record is unattested: {reason}"));
}

fn mint_token(audience: &str) -> Result<(String, Value), String> {
    let url = run::id_token_string("ACTIONS_ID_TOKEN_REQUEST_URL")
        .ok_or("this job has no OIDC token request URL (grant `id-token: write`)")?;
    let bearer = run::id_token_string("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
        .ok_or("this job has no OIDC request token (grant `id-token: write`)")?;
    let separator = if url.contains('?') { '&' } else { '?' };
    let url = format!("{url}{separator}audience={}", percent_encode(audience));
    let body = curl(&url, Some(&bearer))?;
    let response: Value =
        serde_json::from_slice(&body).map_err(|e| format!("OIDC response: {e}"))?;
    let token = response
        .get("value")
        .and_then(Value::as_str)
        .ok_or("OIDC response has no token")?;
    let issued = Token::parse(token)?;
    if issued.claims.get("aud").and_then(Value::as_str) != Some(audience) {
        return Err("GitHub issued a token for another audience".into());
    }
    Ok((token.to_string(), issued.claims))
}

/// The keys a planner can check a token against, selected by `kid`.
pub trait KeySource {
    fn fetch(&self) -> Result<Vec<Key>, String>;
}

/// GitHub's published key set, fetched over HTTPS.
pub struct Jwks {
    pub url: String,
}

impl KeySource for Jwks {
    fn fetch(&self) -> Result<Vec<Key>, String> {
        parse_jwks(&curl(&self.url, None)?)
    }
}

/// One RSA signing key from a JWKS.
#[derive(Clone, Debug)]
pub struct Key {
    kid: String,
    n: Vec<u8>,
    e: Vec<u8>,
}

impl Key {
    fn verifies(&self, signed: &str, signature_bytes: &[u8]) -> bool {
        signature::RsaPublicKeyComponents {
            n: self.n.as_slice(),
            e: self.e.as_slice(),
        }
        .verify(
            &signature::RSA_PKCS1_2048_8192_SHA256,
            signed.as_bytes(),
            signature_bytes,
        )
        .is_ok()
    }
}

/// RSA keys from a JWKS. Entries that are not RS256 signing keys are skipped. A repeated
/// key id is an error, because it would make the key used for a token ambiguous.
pub fn parse_jwks(bytes: &[u8]) -> Result<Vec<Key>, String> {
    let document: Value = serde_json::from_slice(bytes).map_err(|e| format!("JWKS: {e}"))?;
    let entries = document
        .get("keys")
        .and_then(Value::as_array)
        .ok_or("JWKS has no keys array")?;
    let mut keys: Vec<Key> = Vec::new();
    for entry in entries {
        if entry.get("kty").and_then(Value::as_str) != Some("RSA") {
            continue;
        }
        if entry
            .get("alg")
            .is_some_and(|alg| alg.as_str() != Some("RS256"))
            || entry
                .get("use")
                .is_some_and(|usage| usage.as_str() != Some("sig"))
        {
            continue;
        }
        let kid = entry
            .get("kid")
            .and_then(Value::as_str)
            .filter(|kid| !kid.is_empty())
            .ok_or("JWKS RSA key has no kid")?;
        if keys.iter().any(|key| key.kid == kid) {
            return Err(format!("JWKS repeats key id {kid}"));
        }
        let member = |name: &str| {
            entry
                .get(name)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("JWKS key {kid} has no {name}"))
        };
        let n = b64url(member("n")?)?;
        let start = n.iter().position(|byte| *byte != 0).unwrap_or(n.len());
        keys.push(Key {
            kid: kid.into(),
            n: n[start..].to_vec(),
            e: b64url(member("e")?)?,
        });
    }
    if keys.is_empty() {
        return Err("JWKS has no RSA signing keys".into());
    }
    Ok(keys)
}

/// What a token must match besides its signature.
#[derive(Clone, Debug)]
pub struct Policy {
    pub repository: String,
    pub repository_id: String,
    pub repository_owner_id: String,
    /// Full refs whose runs may publish, for example `refs/heads/main`.
    pub refs: Vec<String>,
    pub events: Vec<String>,
}

impl Policy {
    /// Any run of the repository counts: only its identity is checked, not the ref or the event.
    /// A store's provenance is recorded from the claims instead (see [`VerifiedStore`]).
    pub fn repository(repository: &str, repository_id: &str, repository_owner_id: &str) -> Self {
        Self {
            repository: repository.into(),
            repository_id: repository_id.into(),
            repository_owner_id: repository_owner_id.into(),
            refs: Vec::new(),
            events: Vec::new(),
        }
    }

    /// Only runs on the default branch, from the events in [`TRUSTED_EVENTS`], may publish.
    pub fn default_branch(
        repository: &str,
        repository_id: &str,
        repository_owner_id: &str,
        branch: &str,
    ) -> Self {
        Self {
            repository: repository.into(),
            repository_id: repository_id.into(),
            repository_owner_id: repository_owner_id.into(),
            refs: vec![format!("refs/heads/{branch}")],
            events: TRUSTED_EVENTS
                .iter()
                .map(|event| event.to_string())
                .collect(),
        }
    }
}

/// Planner side. The GitHub key set is fetched once, when the first record is checked.
pub struct Verifier<S: KeySource> {
    policy: Policy,
    source: S,
    now: u64,
    ceiling: u64,
    keys: OnceCell<Result<Vec<Key>, String>>,
}

/// A verifier that reads GitHub's published keys.
pub fn github(policy: Policy, now: u64, ceiling: u64) -> Verifier<Jwks> {
    Verifier::new(
        policy,
        Jwks {
            url: JWKS_URL.into(),
        },
        now,
        ceiling,
    )
}

impl<S: KeySource> Verifier<S> {
    pub fn new(policy: Policy, source: S, now: u64, ceiling: u64) -> Self {
        Self {
            policy,
            source,
            now,
            ceiling,
            keys: OnceCell::new(),
        }
    }

    fn keys(&self) -> Result<&[Key], String> {
        match self.keys.get_or_init(|| self.source.fetch()) {
            Ok(keys) => Ok(keys.as_slice()),
            Err(error) => Err(format!("cannot read GitHub's signing keys: {error}")),
        }
    }

    fn verified_token<'a>(&self, text: &'a str, for_record: bool) -> Result<Token<'a>, String> {
        let token = Token::parse(text)?;
        if token.header.get("alg").and_then(Value::as_str) != Some("RS256") {
            return Err("token algorithm is not RS256".into());
        }
        if token.header.get("crit").is_some() {
            return Err("token declares critical extensions".into());
        }
        // A token may name only the key set GitHub publishes. A header that carries or
        // points to a key is refused, not ignored.
        if ["jwk", "jku", "x5u", "x5c"]
            .iter()
            .any(|name| token.header.get(*name).is_some())
        {
            return Err(
                "token declares its own key; only GitHub's published key set is trusted".into(),
            );
        }
        let kid = token
            .header
            .get("kid")
            .and_then(Value::as_str)
            .filter(|kid| !kid.is_empty())
            .ok_or("token has no key id")?;
        if kid.len() > 128
            || !kid
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err("token has invalid key id".into());
        }
        let key = self
            .keys()?
            .iter()
            .find(|key| key.kid == kid)
            .ok_or_else(|| {
                let suffix = if for_record {
                    "; the record is unattested"
                } else {
                    ""
                };
                format!("signing key {kid} is no longer published by GitHub{suffix}")
            })?;
        if !key.verifies(token.signed, &token.signature) {
            return Err("token signature does not verify".into());
        }
        // The claims are read only after the signature has verified.
        if token.claims.get("iss").and_then(Value::as_str) != Some(ISSUER) {
            return Err("token issuer is not GitHub Actions".into());
        }
        Ok(token)
    }

    fn check_record(
        &self,
        job_key: &str,
        path: &str,
        record: &JobRecord,
    ) -> Result<VerifiedAttestation, String> {
        let token = self.verified_token(record.attest.as_deref().ok_or(NO_ATTESTATION)?, true)?;
        self.check_claims(job_key, path, record, &token.claims)
    }

    fn check_claims(
        &self,
        job_key: &str,
        path: &str,
        record: &JobRecord,
        claims: &Value,
    ) -> Result<VerifiedAttestation, String> {
        let text = |name: &str| claims.get(name).and_then(Value::as_str);
        let audience = audience(job_key, record)?;
        if text("aud") != Some(audience.as_str()) {
            return Err("audience does not match this record: it was changed, or its token belongs to another record".into());
        }
        let repository = self.policy.repository.as_str();
        if text("repository") != Some(repository) {
            return Err(format!(
                "repository {} is not {repository}",
                text("repository").unwrap_or("(none)")
            ));
        }
        for (name, expected) in [
            ("repository_id", &self.policy.repository_id),
            ("repository_owner_id", &self.policy.repository_owner_id),
        ] {
            if expected.is_empty() || text(name) != Some(expected.as_str()) {
                return Err(format!("{name} does not match the trusted repository"));
            }
        }
        check_protected(claims)?;
        let iat = claims
            .get("iat")
            .and_then(Value::as_u64)
            .ok_or("token has no integer iat")?;
        if self.ceiling == 0 {
            return Err("plan ceiling must be greater than zero".into());
        }
        if iat > self.now.saturating_add(300) || self.now.saturating_sub(iat) > self.ceiling {
            return Err("token issue time is outside the plan window".into());
        }
        let nbf = claims
            .get("nbf")
            .and_then(Value::as_u64)
            .ok_or("token has no integer nbf")?;
        if nbf > self.now.saturating_add(300) {
            return Err("token is not yet valid".into());
        }
        if record.started > iat.saturating_add(300).saturating_mul(1000) {
            return Err("record starts after its token was issued".into());
        }
        let git_ref = check_ref(claims, |git_ref| {
            self.policy.refs.iter().any(|allowed| allowed == git_ref)
        })?;
        check_event(claims, |event| {
            self.policy.events.iter().any(|allowed| allowed == event)
        })?;
        let commit = record.commit.as_deref().ok_or("record has no commit")?;
        if text("sha") != Some(commit) {
            return Err("sha does not match the record's commit".into());
        }
        let run = record.run.as_deref().ok_or("record has no run")?;
        let token_run = format!(
            "{}/{}",
            number(claims, "run_id")?,
            number(claims, "run_attempt")?
        );
        if token_run != run {
            return Err(format!(
                "run {token_run} does not match the record's run {run}"
            ));
        }
        let workflow = format!("{repository}/{path}@{git_ref}");
        let workflow_ref = text("workflow_ref").ok_or("token has no workflow ref")?;
        if workflow_ref != workflow {
            return Err(format!(
                "workflow {workflow_ref} is not the planned job's workflow {workflow}"
            ));
        }
        // GITHUB_WORKFLOW_REF names the caller of a reusable workflow. The job_workflow_ref
        // claim names the file that ran the job, so a job from a called workflow with the
        // planned job's id is refused.
        let job_ref = match claims.get("job_workflow_ref") {
            None => workflow_ref,
            Some(Value::String(job_ref)) => job_ref.as_str(),
            Some(_) => return Err(MALFORMED.into()),
        };
        if job_ref != workflow_ref {
            return Err(format!(
                "job ran in reusable workflow {job_ref}, which the planned job does not name"
            ));
        }
        if record.workflow_ref.as_deref() != Some(workflow_ref) {
            return Err("record workflow ref differs from the token".into());
        }
        if record
            .job_workflow_ref
            .as_deref()
            .is_some_and(|recorded| recorded != job_ref)
        {
            return Err("record job workflow ref differs from the token".into());
        }
        Ok(VerifiedAttestation { iat })
    }
}

/// Authenticated issuance time. For each proof use `now - min(proof.created, iat)`
/// when enforcing that step's maximum age. Obtain only via `verify`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedAttestation {
    iat: u64,
}

impl VerifiedAttestation {
    pub fn iat(&self) -> u64 {
        self.iat
    }
}

impl<S: KeySource> Verifier<S> {
    pub fn verify(
        &self,
        spec: &JobSpec,
        record: &JobRecord,
    ) -> Result<VerifiedAttestation, (Code, String)> {
        let job_key = spec
            .key
            .as_deref()
            .ok_or((Code::Unattested, "job has no key".into()))?;
        self.check_record(job_key, &spec.path, record)
            .map_err(|reason| (Code::Unattested, reason))
    }
}
impl<S: KeySource> RecordCheck for Verifier<S> {
    fn check(&self, spec: &JobSpec, record: &JobRecord) -> Result<(), (Code, String)> {
        self.verify(spec, record).map(|_| ())
    }
}

const STORE_ATTESTATION: &str = "attest-v1.json";
// An older default-branch store remains usable for this window, including proofs the
// default branch has since dropped. Tokens are not bound to the newest store.
const STORE_MAX_AGE: u64 = 7 * 24 * 60 * 60;
const MAX_STORE_ATTESTATION: u64 = 64 * 1024;

#[derive(serde::Serialize, serde::Deserialize)]
struct StoreAttestation {
    v: u8,
    digest: String,
    token: String,
}

/// Where a verified store came from, read from the attested token's claims. A run is
/// accepted for what it observed, not for the job or event that ran it, so none of these
/// fields decides acceptance: they record who made the store, for blame and revocation.
#[allow(dead_code)]
pub(crate) struct VerifiedStore {
    pub(crate) event: String,
    pub(crate) git_ref: String,
    pub(crate) issued_at: String,
    pub(crate) run_id: Option<String>,
    pub(crate) run_attempt: Option<String>,
    pub(crate) sha: Option<String>,
}

/// Open only regular files, without following a symlink on Unix.
fn open_store_file(path: &Path) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|error| format!("cannot open {:?}: {error}", path))?;
    if !file
        .metadata()
        .map_err(|error| format!("cannot inspect {:?}: {error}", path))?
        .is_file()
    {
        return Err(format!("{:?} is not a regular file", path));
    }
    Ok(file)
}

fn collect_store_files(
    store: &Path,
    directory: &Path,
    excluded: bool,
    files: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    let entries = fs::read_dir(directory)
        .map_err(|error| format!("cannot read directory {:?}: {error}", directory))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("cannot read store entry: {error}"))?;
        let path = entry.path();
        let relative = path
            .strip_prefix(store)
            .map_err(|_| "store entry is outside the store")?;
        let kind = entry
            .file_type()
            .map_err(|error| format!("cannot inspect {:?}: {error}", path))?;
        if kind.is_symlink() {
            return Err(format!("{:?} is a symlink", path));
        }
        if crate::metrics::exclusion::is_local_metrics_dir(relative, kind.is_dir()) {
            continue;
        }
        let in_locks = excluded || relative == Path::new("locks");
        if kind.is_dir() {
            collect_store_files(store, &path, in_locks, files)?;
        } else if kind.is_file() {
            if !excluded && relative != Path::new(STORE_ATTESTATION) {
                let mut parts = Vec::new();
                for component in relative.components() {
                    let part = component
                        .as_os_str()
                        .to_str()
                        .ok_or("store path is not UTF-8")?;
                    parts.push(part);
                }
                files.push((parts.join("/"), path));
            }
        } else {
            return Err(format!("{:?} is not a regular file or directory", path));
        }
    }
    Ok(())
}

pub(crate) fn validate_store_scope(scope: &str) -> Result<(), String> {
    if scope.is_empty()
        || scope.len() > 128
        || !scope
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(
            "store scope must be 1 to 128 ASCII letters, digits, underscores or hyphens".into(),
        );
    }
    Ok(())
}

/// Hash `scope\0<scope>\n` first, followed by sorted lines
/// `<relative UTF-8 path>\0<decimal size>\0<file BLAKE3 hex>\n`.
/// The root attestation, root locks/ and the real root metrics/ directory are excluded.
pub(crate) fn store_digest(store: &Path, scope: &str) -> Result<String, String> {
    validate_store_scope(scope)?;
    let metadata = fs::symlink_metadata(store)
        .map_err(|error| format!("cannot inspect store {:?}: {error}", store))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("store is not a directory".into());
    }
    let mut files = Vec::new();
    collect_store_files(store, store, false, &mut files)?;
    let mut lines = Vec::with_capacity(files.len());
    for (relative, path) in files {
        let mut file = open_store_file(&path)?;
        let size = file
            .metadata()
            .map_err(|error| format!("cannot inspect {:?}: {error}", path))?
            .len();
        let mut hasher = blake3::Hasher::new();
        let read = std::io::copy(&mut file, &mut hasher)
            .map_err(|error| format!("cannot hash {:?}: {error}", path))?;
        if read != size {
            return Err(format!("{:?} changed while hashing", path));
        }
        lines.push(format!(
            "{relative}\0{size}\0{}\n",
            hasher.finalize().to_hex()
        ));
    }
    lines.sort_unstable();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"scope\0");
    hasher.update(scope.as_bytes());
    hasher.update(b"\n");
    for line in lines {
        hasher.update(line.as_bytes());
    }
    Ok(format!("s-{}", &hasher.finalize().to_hex()[..32]))
}

fn attest_store_with(
    store: &Path,
    scope: &str,
    mint: impl FnOnce(&str) -> Result<String, String>,
) -> Result<String, String> {
    let digest = store_digest(store, scope)?;
    let token = mint(&format!("stoop:{digest}"))?;
    let attestation = StoreAttestation {
        v: 1,
        digest: digest.clone(),
        token,
    };
    let path = store.join(STORE_ATTESTATION);
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("cannot replace store attestation: {error}")),
    }
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .stored(store)
        .open(&path)
        .map_err(|error| format!("cannot create store attestation: {error}"))?;
    if let Err(error) = serde_json::to_writer(file, &attestation) {
        let _ = fs::remove_file(path);
        return Err(format!("cannot write store attestation: {error}"));
    }
    Ok(digest)
}

/// Mint and write an attestation over `scope\0<scope>\n` followed by sorted
/// `<relative UTF-8 path>\0<decimal size>\0<file BLAKE3 hex>\n` lines.
/// Scope must contain 1 to 128 ASCII letters, digits, underscores or hyphens.
#[allow(dead_code)]
pub(crate) fn attest_store(store: &Path, scope: &str) -> Result<String, String> {
    attest_store_with(store, scope, |audience| {
        mint_token(audience).map(|(token, _)| token)
    })
}

fn store_policy() -> Result<Policy, String> {
    let required = |name: &str| run::env_str(name).ok_or_else(|| format!("{name} is not set"));
    let repository = required("GITHUB_REPOSITORY")?;
    let repository_id = required("GITHUB_REPOSITORY_ID")?;
    let owner_id = required("GITHUB_REPOSITORY_OWNER_ID")?;
    Ok(Policy::repository(&repository, &repository_id, &owner_id))
}

/// Verify a store against GitHub's keys, this run's repository identity and the
/// scope. The digest hashes `scope\0<scope>\n` first, followed by sorted
/// `<relative UTF-8 path>\0<decimal size>\0<file BLAKE3 hex>\n` lines.
/// Scope must contain 1 to 128 ASCII letters, digits, underscores or hyphens.
/// Any run of this repository with `id-token: write` can attest a store. The verifier checks
/// that the token is GitHub's, names this repository and owner, and covers this exact store
/// and scope. It does not restrict the ref, the event, the workflow or the job: a store is
/// accepted for what it holds, and its provenance is recorded in [`VerifiedStore`].
#[allow(dead_code)]
pub(crate) fn verify_store(store: &Path, scope: &str) -> Result<VerifiedStore, String> {
    validate_store_scope(scope)?;
    let policy = store_policy()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system time is before the Unix epoch")?
        .as_secs();
    verify_store_with(&github(policy, now, STORE_MAX_AGE), store, scope)
}

fn verify_store_with<S: KeySource>(
    verifier: &Verifier<S>,
    store: &Path,
    scope: &str,
) -> Result<VerifiedStore, String> {
    let digest = store_digest(store, scope)?;
    let mut file = open_store_file(&store.join(STORE_ATTESTATION))?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_STORE_ATTESTATION + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read store attestation: {error}"))?;
    if bytes.len() as u64 > MAX_STORE_ATTESTATION {
        return Err("store attestation is too large".into());
    }
    let attestation: StoreAttestation = serde_json::from_slice(&bytes)
        .map_err(|error| format!("invalid store attestation: {error}"))?;
    if attestation.v != 1 {
        return Err("unsupported store attestation version".into());
    }
    if attestation.digest != digest {
        return Err("store digest does not match attestation".into());
    }
    let token = verifier.verified_token(&attestation.token, false)?;
    let claims = &token.claims;
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    if text("aud") != Some(format!("stoop:{digest}").as_str()) {
        return Err("token audience does not match the store".into());
    }
    for (name, expected) in [
        ("repository", &verifier.policy.repository),
        ("repository_id", &verifier.policy.repository_id),
        ("repository_owner_id", &verifier.policy.repository_owner_id),
    ] {
        if expected.is_empty() || text(name) != Some(expected.as_str()) {
            return Err(format!("{name} does not match the trusted repository"));
        }
    }
    // Provenance only: a token without a ref or an event cannot say where the store came from.
    let git_ref = check_ref(claims, |_| true)?;
    check_event(claims, |_| true)?;
    let event = text("event_name").ok_or(MISSING_EVENT_REASON)?;
    let iat = claims
        .get("iat")
        .and_then(Value::as_u64)
        .ok_or("token has no integer iat")?;
    if iat > verifier.now.saturating_add(300) || verifier.now.saturating_sub(iat) > STORE_MAX_AGE {
        return Err("token issue time is outside the store window".into());
    }
    Ok(VerifiedStore {
        event: event.to_owned(),
        git_ref: git_ref.to_owned(),
        issued_at: iso_time(iat)?,
        run_id: text("run_id").map(str::to_owned),
        run_attempt: text("run_attempt").map(str::to_owned),
        sha: text("sha").map(str::to_owned),
    })
}

fn iso_time(seconds: u64) -> Result<String, String> {
    let days = i64::try_from(seconds / 86_400).map_err(|_| "token issue time is too large")?;
    let z = days
        .checked_add(719_468)
        .ok_or("token issue time is too large")?;
    let era = z / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    let day_seconds = seconds % 86_400;
    let hour = day_seconds / 3_600;
    let minute = (day_seconds % 3_600) / 60;
    let second = day_seconds % 60;
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

/// A compact JWS whose parts have been decoded but whose signature has not been checked.
struct Token<'a> {
    header: Value,
    claims: Value,
    signed: &'a str,
    signature: Vec<u8>,
}

impl<'a> Token<'a> {
    fn parse(text: &'a str) -> Result<Self, String> {
        if text.len() > MAX_TOKEN {
            return Err("token is too large".into());
        }
        let mut parts = text.split('.');
        let (Some(head), Some(body), Some(sig), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(MALFORMED.into());
        };
        Ok(Self {
            header: json_object(&b64url(head)?)?,
            claims: json_object(&b64url(body)?)?,
            signed: &text[..head.len() + 1 + body.len()],
            signature: b64url(sig)?,
        })
    }
}

fn json_object(bytes: &[u8]) -> Result<Value, String> {
    match serde_json::from_slice::<Value>(bytes) {
        Ok(value) if value.is_object() => Ok(value),
        _ => Err(MALFORMED.into()),
    }
}

fn number(claims: &Value, name: &str) -> Result<String, String> {
    match claims.get(name) {
        Some(Value::String(text)) => Ok(text.clone()),
        Some(Value::Number(number)) => Ok(number.to_string()),
        _ => Err(format!("token has no {name}")),
    }
}

/// Strict base64url without padding. Non-canonical trailing bits are refused, so each
/// token has exactly one encoding.
pub(crate) fn b64url(text: &str) -> Result<Vec<u8>, String> {
    if text.len() % 4 == 1 {
        return Err(MALFORMED.into());
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err(MALFORMED.into()),
        };
        acc = (acc << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if acc != 0 {
        return Err("token encoding is not canonical".into());
    }
    Ok(out)
}

fn percent_encode(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (byte as char).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

use crate::http::quote;

/// One HTTPS GET with curl. The URL and the bearer token go over stdin, so the token
/// never appears in the process list.
fn curl(url: &str, bearer: Option<&str>) -> Result<Vec<u8>, String> {
    if url.contains(['\n', '\r']) {
        return Err("URL contains a line break".into());
    }
    let mut config = format!(
        "url = {}\nheader = \"Accept: application/json\"\n",
        quote(url)
    );
    if let Some(bearer) = bearer {
        if bearer.contains(['\n', '\r']) {
            return Err("request token contains a line break".into());
        }
        config.push_str(&format!(
            "header = {}\n",
            quote(&format!("Authorization: bearer {bearer}"))
        ));
    }
    let mut child = curl_command(url)
        .spawn()
        .map_err(|e| format!("cannot run curl: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(config.as_bytes())
            .map_err(|e| format!("curl: {e}"))?;
    }
    let output = child.wait_with_output().map_err(|e| format!("curl: {e}"))?;
    if output.status.success() {
        return Ok(output.stdout);
    }
    if bearer.is_some() {
        return Err(match output.status.code() {
            Some(code) => format!("curl request failed (exit status {code})"),
            None => "curl request failed (terminated without an exit status)".into(),
        });
    }
    let error = String::from_utf8_lossy(&output.stderr);
    Err(format!(
        "curl failed: {}",
        error.lines().next().unwrap_or("no output").trim()
    ))
}

fn curl_command(url: &str) -> Command {
    let mut command = Command::new("curl");
    crate::journal::configure_locked_helper(&mut command);
    command
        .args([
            "-q",
            "--proto",
            if cfg!(test) && url.starts_with("http://127.0.0.1:") {
                "=http,https"
            } else {
                "=https"
            },
            "--silent",
            "--show-error",
            "--fail",
            "--max-time",
            "30",
            "--max-filesize",
            MAX_RESPONSE,
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) mod tests;

// These end-to-end cases exercise journal publication, which is Unix-only.
#[cfg(all(test, unix))]
mod e2e;

#[cfg(test)]
mod store_tests;

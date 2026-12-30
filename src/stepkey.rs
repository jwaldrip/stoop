use serde::{Deserialize, Serialize};

/// The script path, workflow, and job identify the producer, not the command.
/// If the script reads runner variables, their values count as environment inputs.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct ShellIdentity {
    pub body_hash: String,
    pub cwd: String,
    /// URL-safe base64 of each argument's exact operating-system bytes.
    pub args: Vec<String>,
    pub matrix: Option<String>,
}

impl ShellIdentity {
    pub(crate) fn new(
        body_hash: &blake3::Hash,
        cwd: String,
        args: &[std::ffi::OsString],
        matrix: Option<String>,
    ) -> Self {
        Self {
            body_hash: body_hash.to_hex().to_string(),
            cwd,
            args: args
                .iter()
                .map(|arg| crate::pass::encode_chunk(arg.as_encoded_bytes()))
                .collect(),
            matrix,
        }
    }

    /// Recompute the shell key without trusting the transient script filename.
    #[cfg(test)]
    pub(crate) fn key(&self, scope: Option<&str>) -> Option<String> {
        self.key_with_argv(scope, None)
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn matches(
        &self,
        key: &str,
        cwd: &str,
        scope: Option<&str>,
        argv: &[String],
    ) -> bool {
        self.cwd == cwd && self.key_with_argv(scope, Some(argv)).as_deref() == Some(key)
    }

    fn key_with_argv(&self, scope: Option<&str>, argv: Option<&[String]>) -> Option<String> {
        let hash = blake3::Hash::from_hex(&self.body_hash).ok()?;
        if hash.to_hex().as_str() != self.body_hash
            || self
                .matrix
                .as_deref()
                .is_some_and(|matrix| !valid_identity_matrix(matrix))
        {
            return None;
        }
        let args: Option<Vec<Vec<u8>>> = self
            .args
            .iter()
            .map(|arg| crate::pass::decode_chunk(arg).ok())
            .collect();
        let args = args?;
        if let Some(argv) = argv {
            let prefix = ["bash", "--noprofile", "--norc", "-eo", "pipefail", "--"];
            if argv.len() != prefix.len() + 1 + args.len()
                || !argv
                    .iter()
                    .take(prefix.len())
                    .map(String::as_str)
                    .eq(prefix)
                || !argv
                    .iter()
                    .skip(prefix.len() + 1)
                    .zip(&args)
                    .all(|(saved, bytes)| saved == &String::from_utf8_lossy(bytes))
            {
                return None;
            }
        }
        Some(scoped(
            &key_fields(
                &hash,
                &self.cwd,
                args.iter().map(Vec::as_slice),
                self.matrix.as_deref(),
            ),
            scope,
        ))
    }
}

pub fn sh_key(
    body: &[u8],
    cwd_key: &str,
    args: &[std::ffi::OsString],
    matrix: Option<&str>,
) -> String {
    sh_key_from_hash(&blake3::hash(body), cwd_key, args, matrix)
}

pub(crate) fn sh_key_from_hash(
    body_hash: &blake3::Hash,
    cwd_key: &str,
    args: &[std::ffi::OsString],
    matrix: Option<&str>,
) -> String {
    key_fields(
        body_hash,
        cwd_key,
        args.iter().map(|arg| arg.as_encoded_bytes()),
        matrix,
    )
}

fn key_fields<'a>(
    body_hash: &blake3::Hash,
    cwd_key: &str,
    args: impl Iterator<Item = &'a [u8]>,
    matrix: Option<&str>,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"stoop-sh-key-v3\0");
    let mut add = |field: &[u8]| {
        h.update(&(field.len() as u64).to_le_bytes());
        h.update(field);
    };
    add(body_hash.as_bytes());
    add(cwd_key.as_bytes());
    for field in args {
        add(field);
    }
    if let Some(matrix) = matrix {
        h.update(b"\0matrix\0");
        h.update(matrix.as_bytes());
    }
    format!("sh-{}", &h.finalize().to_hex()[..20])
}

/// Apply the repository identity used when a proof store is shared across roots.
pub fn scoped(key: &str, scope: Option<&str>) -> String {
    let Some(scope) = scope else {
        return key.to_string();
    };
    let mut h = blake3::Hasher::new();
    h.update(key.as_bytes());
    h.update(&[0]);
    h.update(scope.as_bytes());
    format!("sh-{}", &h.finalize().to_hex()[..20])
}

/// Combine the canonical matrix with explicitly declared dimensions without storing their values.
pub(crate) fn identity_matrix(
    matrix: Option<&str>,
    vars: &std::collections::BTreeMap<String, Option<String>>,
) -> Result<Option<String>, String> {
    if let Some(matrix) = matrix {
        if canonical_matrix(matrix)?.as_deref() != Some(matrix) {
            return Err("matrix identity is not canonical".into());
        }
    }
    if vars.is_empty() {
        return Ok(matrix.map(str::to_owned));
    }
    let mut hash = blake3::Hasher::new();
    hash.update(b"stoop-identity-env-v1\0");
    fn field(hash: &mut blake3::Hasher, value: &[u8]) {
        hash.update(&(value.len() as u64).to_le_bytes());
        hash.update(value);
    }
    match matrix {
        Some(matrix) => {
            hash.update(&[1]);
            field(&mut hash, matrix.as_bytes());
        }
        None => {
            hash.update(&[0]);
        }
    }
    for (name, value) in vars {
        validate_identity_name(name)?;
        field(&mut hash, name.as_bytes());
        match value {
            Some(value) => {
                hash.update(&[1]);
                field(&mut hash, value.as_bytes());
            }
            None => {
                hash.update(&[0]);
            }
        }
    }
    Ok(Some(format!(
        "stoop-identity-v1:{}",
        hash.finalize().to_hex()
    )))
}

fn valid_identity_matrix(value: &str) -> bool {
    if let Some(hash) = value.strip_prefix("stoop-identity-v1:") {
        return hash.len() == 64
            && hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    }
    canonical_matrix(value).ok().flatten().as_deref() == Some(value)
}

pub(crate) fn validate_identity_name(name: &str) -> Result<(), String> {
    let mut bytes = name.bytes();
    if !bytes
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        || !bytes.all(|c| c.is_ascii_alphanumeric() || c == b'_')
    {
        return Err("invalid identity environment name".into());
    }
    let upper = name.to_ascii_uppercase();
    if upper.starts_with("STOOP_")
        || crate::ci_env::is_ci(&upper, &std::collections::BTreeSet::new())
    {
        return Err("volatile control cannot be an identity environment name".into());
    }
    Ok(())
}

/// Parallel shards run the same command and pick their share from these variables, which
/// are not inputs otherwise. A job split in more than one keys on its index and total.
const SHARD_VARIABLES: [(&str, &str); 4] = [
    ("CI_NODE_INDEX", "CI_NODE_TOTAL"),
    ("CIRCLE_NODE_INDEX", "CIRCLE_NODE_TOTAL"),
    ("BUILDKITE_PARALLEL_JOB", "BUILDKITE_PARALLEL_JOB_COUNT"),
    ("BITBUCKET_PARALLEL_STEP", "BITBUCKET_PARALLEL_STEP_COUNT"),
];

/// The matrix identity of a parallel shard, or `None` for a job that is not split.
pub(crate) fn shard_matrix(value: impl Fn(&str) -> Option<String>) -> Option<String> {
    let mut shard = serde_json::Map::new();
    for (index_name, total_name) in SHARD_VARIABLES {
        let split = value(total_name)
            .and_then(|total| total.trim().parse::<u64>().ok())
            .filter(|total| *total > 1);
        if let (Some(total), Some(index)) = (split, value(index_name)) {
            shard.insert(index_name.into(), index.trim().into());
            shard.insert(total_name.into(), total.to_string().into());
        }
    }
    (!shard.is_empty()).then(|| serde_json::Value::Object(shard).to_string())
}

/// Resolve only declared values. The returned identity never contains raw environment data.
pub(crate) fn runtime_identity(names: &[String]) -> Result<Option<String>, String> {
    let matrix = match std::env::var("STOOP_MATRIX") {
        Ok(value) => canonical_matrix(&value)?,
        Err(std::env::VarError::NotPresent) => None,
        Err(_) => return Err("STOOP_MATRIX is not valid UTF-8".into()),
    };
    // An explicit matrix already says which leg this is.
    let matrix = matrix.or_else(|| shard_matrix(|name| std::env::var(name).ok()));
    let mut vars = std::collections::BTreeMap::new();
    let declarations = match std::env::var("STOOP_IDENTITY_ENV") {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => String::new(),
        Err(_) => return Err("STOOP_IDENTITY_ENV is not valid UTF-8".into()),
    };
    for name in names.iter().map(String::as_str).chain(
        declarations
            .split('\n')
            .map(|line| line.strip_suffix('\r').unwrap_or(line))
            .filter(|line| !line.is_empty()),
    ) {
        validate_identity_name(name)?;
        let value = match std::env::var(name) {
            Ok(value) => Some(value),
            Err(std::env::VarError::NotPresent) => None,
            Err(_) => return Err("identity environment value is not valid UTF-8".into()),
        };
        vars.insert(name.to_owned(), value);
    }
    identity_matrix(matrix.as_deref(), &vars)
}

/// Partition an already-derived ordinary command key without allowing a named key to erase it.
pub(crate) fn partition_key(key: &str, identity: Option<&str>) -> String {
    let Some(identity) = identity else {
        return key.to_owned();
    };
    let mut hash = blake3::Hasher::new();
    hash.update(b"stoop-command-identity-v1\0");
    for field in [key, identity] {
        hash.update(&(field.len() as u64).to_le_bytes());
        hash.update(field.as_bytes());
    }
    format!("cmd-{}", &hash.finalize().to_hex()[..20])
}

pub fn canonical_matrix(raw: &str) -> Result<Option<String>, String> {
    if raw.trim().is_empty() {
        return Ok(None);
    }
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(serde_json::Value::Null) => Ok(None),
        Ok(serde_json::Value::Object(o)) if o.is_empty() => Ok(None),
        Ok(value) => Ok(Some(value.to_string())),
        Err(e) => Err(format!("invalid STOOP_MATRIX: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explicit_dimensions_are_stable_private_and_presence_separated() {
        use std::collections::BTreeMap;
        let empty = BTreeMap::new();
        let matrix = Some(r#"{"shard":1}"#);
        assert_eq!(identity_matrix(matrix, &empty).unwrap().as_deref(), matrix);
        let mut vars = BTreeMap::new();
        vars.insert("SHARD".to_string(), Some("private-value".to_string()));
        vars.insert("OPTION".to_string(), None);
        let first = identity_matrix(matrix, &vars).unwrap().unwrap();
        assert!(!first.contains("private-value"));
        let identity = ShellIdentity::new(
            &blake3::hash(b"script"),
            ".".into(),
            &[],
            Some(first.clone()),
        );
        assert!(identity.key(None).is_some());
        let mut reverse = BTreeMap::new();
        reverse.insert("OPTION".to_string(), None);
        reverse.insert("SHARD".to_string(), Some("private-value".to_string()));
        assert_eq!(
            Some(first.clone()),
            identity_matrix(matrix, &reverse).unwrap()
        );
        reverse.insert("OPTION".into(), Some(String::new()));
        assert_ne!(
            Some(first.clone()),
            identity_matrix(matrix, &reverse).unwrap()
        );
        reverse.insert("OPTION".into(), None);
        reverse.insert("SHARD".into(), Some("another".into()));
        assert_ne!(
            Some(first.clone()),
            identity_matrix(matrix, &reverse).unwrap()
        );
        assert_ne!(
            Some(first.clone()),
            identity_matrix(Some(r#"{"shard":2}"#), &vars).unwrap()
        );
        assert_ne!(
            Some(first.clone()),
            canonical_matrix(&serde_json::to_string(&first).unwrap()).unwrap()
        );
        assert!(identity_matrix(Some("{bad"), &vars).is_err());
        for name in [
            "",
            "1TEST",
            "NOT-VALID",
            "CI",
            "github_run_id",
            "RUNNER_TEMP",
            "STOOP_FULL",
        ] {
            assert!(validate_identity_name(name).is_err(), "{name}");
        }
    }

    #[test]
    fn identity_partitions_the_whole_existing_key() {
        let first = partition_key("named", Some(r#"{"shard":1}"#));
        let second = partition_key("named", Some(r#"{"shard":2}"#));
        assert_ne!(first, second);
        assert_ne!(first, partition_key("other", Some(r#"{"shard":1}"#)));
        assert_eq!(partition_key("named", None), "named");
        assert_ne!(
            sh_key(b"script", "src", &[], Some(r#"{"shard":1}"#)),
            sh_key(b"changed", "src", &[], Some(r#"{"shard":1}"#))
        );
    }

    #[test]
    fn matches_cwd_and_argument_derivation() {
        let body = b"echo hello\n";
        let args = vec![std::ffi::OsString::from("argument")];
        let mut expected = blake3::Hasher::new();
        expected.update(b"stoop-sh-key-v3\0");
        let body_hash = blake3::hash(body);
        for field in [body_hash.as_bytes().as_slice(), b"src", b"argument"] {
            expected.update(&(field.len() as u64).to_le_bytes());
            expected.update(field);
        }
        assert_eq!(
            sh_key(body, "src", &args, None),
            format!("sh-{}", &expected.finalize().to_hex()[..20])
        );
        assert_ne!(
            sh_key(body, "src", &args, None),
            sh_key(body, "src", &[], None)
        );
    }

    #[test]
    fn recorded_shell_identity_recomputes_scoped_key() {
        let args = vec![std::ffi::OsString::from("argument")];
        let body = b"echo hello\n";
        let matrix = Some(r#"{"os":"linux"}"#.to_string());
        let identity = ShellIdentity::new(&blake3::hash(body), "src".into(), &args, matrix.clone());
        let expected = scoped(
            &sh_key(body, "src", &args, matrix.as_deref()),
            Some("scope"),
        );
        assert_eq!(identity.key(Some("scope")), Some(expected));
        let mut changed = identity.clone();
        changed.body_hash = blake3::hash(b"different").to_hex().to_string();
        assert_ne!(identity.key(None), changed.key(None));
        changed = identity.clone();
        changed.cwd = "other".into();
        assert_ne!(identity.key(None), changed.key(None));
        changed = identity.clone();
        changed.matrix = Some(r#"{"os":"macos"}"#.into());
        assert_ne!(identity.key(None), changed.key(None));
        changed.matrix = Some("not json".into());
        assert!(changed.key(None).is_none());
    }
    #[test]
    fn matrix_separates_and_canonicalizes() {
        let a = canonical_matrix("{\"z\": 1, \"a\": {\"y\":2,\"x\":1}}")
            .unwrap()
            .unwrap();
        let b = canonical_matrix("{\"a\":{\"x\":1,\"y\":2},\"z\":1}")
            .unwrap()
            .unwrap();
        assert_eq!(a, b);
        assert_ne!(sh_key(b"x", "", &[], Some(&a)), sh_key(b"x", "", &[], None));
        for v in ["", "null", "{}", "  { }  "] {
            assert_eq!(canonical_matrix(v).unwrap(), None);
        }
        assert!(canonical_matrix("bad").is_err());
    }
}

#[cfg(all(test, unix))]
mod non_utf8_args {
    use super::sh_key;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn non_utf8_arguments_are_keyed_by_their_exact_bytes() {
        let fe = [OsString::from_vec(b"\xfe".to_vec())];
        let ff = [OsString::from_vec(b"\xff".to_vec())];
        assert_ne!(
            sh_key(b"echo", "src", &fe, None),
            sh_key(b"echo", "src", &ff, None)
        );
    }
}

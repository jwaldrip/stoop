use serde::{Deserialize, Serialize};

/// The script path is ephemeral. Store the script hash and exact key inputs instead.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct ShellIdentity {
    pub body_hash: String,
    pub workflow: String,
    pub job: String,
    pub cwd: String,
    /// URL-safe base64 of each argument's exact operating-system bytes.
    pub args: Vec<String>,
    pub matrix: Option<String>,
}

impl ShellIdentity {
    pub(crate) fn new(
        body_hash: &blake3::Hash,
        workflow: String,
        job: String,
        cwd: String,
        args: &[std::ffi::OsString],
        matrix: Option<String>,
    ) -> Self {
        Self {
            body_hash: body_hash.to_hex().to_string(),
            workflow,
            job,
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
            || self.matrix.as_deref().is_some_and(|matrix| {
                canonical_matrix(matrix).ok().flatten().as_deref() != Some(matrix)
            })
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
                &self.workflow,
                &self.job,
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
    workflow: &str,
    job: &str,
    cwd_key: &str,
    args: &[std::ffi::OsString],
    matrix: Option<&str>,
) -> String {
    sh_key_from_hash(&blake3::hash(body), workflow, job, cwd_key, args, matrix)
}

pub(crate) fn sh_key_from_hash(
    body_hash: &blake3::Hash,
    workflow: &str,
    job: &str,
    cwd_key: &str,
    args: &[std::ffi::OsString],
    matrix: Option<&str>,
) -> String {
    key_fields(
        body_hash,
        workflow,
        job,
        cwd_key,
        args.iter().map(|arg| arg.as_encoded_bytes()),
        matrix,
    )
}

fn key_fields<'a>(
    body_hash: &blake3::Hash,
    workflow: &str,
    job: &str,
    cwd_key: &str,
    args: impl Iterator<Item = &'a [u8]>,
    matrix: Option<&str>,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"stoop-sh-key-v2\0");
    let mut add = |field: &[u8]| {
        h.update(&(field.len() as u64).to_le_bytes());
        h.update(field);
    };
    for field in [
        body_hash.as_bytes().as_slice(),
        workflow.as_bytes(),
        job.as_bytes(),
        cwd_key.as_bytes(),
    ] {
        add(field);
    }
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
    fn matches_cwd_and_argument_derivation() {
        let body = b"echo hello\n";
        let args = vec![std::ffi::OsString::from("argument")];
        let mut expected = blake3::Hasher::new();
        expected.update(b"stoop-sh-key-v2\0");
        let body_hash = blake3::hash(body);
        for field in [
            body_hash.as_bytes().as_slice(),
            b"workflow",
            b"job",
            b"src",
            b"argument",
        ] {
            expected.update(&(field.len() as u64).to_le_bytes());
            expected.update(field);
        }
        assert_eq!(
            sh_key(body, "workflow", "job", "src", &args, None),
            format!("sh-{}", &expected.finalize().to_hex()[..20])
        );
        assert_ne!(
            sh_key(body, "workflow", "job", "src", &args, None),
            sh_key(body, "workflow", "job", "src", &[], None)
        );
    }

    #[test]
    fn recorded_shell_identity_recomputes_scoped_key() {
        let args = vec![std::ffi::OsString::from("argument")];
        let body = b"echo hello\n";
        let matrix = Some(r#"{"os":"linux"}"#.to_string());
        let identity = ShellIdentity::new(
            &blake3::hash(body),
            "workflow".into(),
            "job".into(),
            "src".into(),
            &args,
            matrix.clone(),
        );
        let expected = scoped(
            &sh_key(body, "workflow", "job", "src", &args, matrix.as_deref()),
            Some("scope"),
        );
        assert_eq!(identity.key(Some("scope")), Some(expected));
        let mut changed = identity.clone();
        changed.body_hash = blake3::hash(b"different").to_hex().to_string();
        assert_ne!(identity.key(None), changed.key(None));
        changed = identity.clone();
        changed.job = "other".into();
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
        assert_ne!(
            sh_key(b"x", "w", "j", "", &[], Some(&a)),
            sh_key(b"x", "w", "j", "", &[], None)
        );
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
            sh_key(b"echo", "workflow", "job", "src", &fe, None),
            sh_key(b"echo", "workflow", "job", "src", &ff, None)
        );
    }
}

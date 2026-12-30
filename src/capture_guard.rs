//! Refuse to capture outputs that appear to hold a secret.
//!
//! Capture copies bytes into a store that later runs read, and with a shared backend other jobs and
//! machines do too. The guard runs before any byte enters the local store, fails closed, and applies
//! to the whole proof: one match means no outputs are captured for it, and the proof is recorded
//! without them (it still skips when the files are already in place). It names the path and the
//! rule and never prints a value.
//!
//! It cannot prove that no secret is present. It finds values the run's environment holds, the
//! shapes of common credentials, and file names that usually carry them. A file that matches by
//! accident is allowed by path with `STOOP_CAPTURE_ALLOW`, never by rule.

use regex::bytes::{RegexSet, RegexSetBuilder};
use std::sync::Arc;

/// Shorter environment values are too common to mean anything.
const MIN_VALUE: usize = 8;
/// A longer value is matched by its first bytes, which any copy of the whole value contains.
const MAX_NEEDLE: usize = 256;
/// Bytes kept between chunks, more than any match needs to be seen whole.
const CARRY: usize = 2048;
/// More secret-named variables than this is not a real run; the guard refuses to build.
const MAX_VARIABLES: usize = 256;

/// Content rules. Every pattern is satisfied by a bounded prefix of its match, so a scan can
/// resume from a short tail of the previous chunk.
const CONTENT_RULES: &[(&str, &str)] = &[
    (
        "PEM private key",
        // The header alone is also text in anything that parses PEM, a TLS library in a compiled
        // binary among them, so a key is the header with its body after it: base64, or the
        // headers of an encrypted legacy key. The line break may be written out, as in JSON.
        r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[ \t]{0,8}(?:\r?\n|\\r\\n|\\n)(?:Proc-Type:|[A-Za-z0-9+/]{16})",
    ),
    (
        "AWS access key id",
        r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA)[0-9A-Z]{16}\b",
    ),
    (
        "GitHub token",
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})",
    ),
    (
        "npm auth token",
        r#"_authToken\s{0,8}=\s{0,8}["']?[^\s$"'][^\s"']{7,}"#,
    ),
    ("Slack token", r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}"),
    (
        "service account private key",
        r#""private_key"\s{0,16}:\s{0,16}"[^"]{20,}"#,
    ),
    (
        "bearer token next to a credential key",
        r#"(?i)(?:(?:token|secret|password|authorization|api[_-]?key)["']?\s{0,16}[:=]\s{0,16}["']?(?:bearer\s{1,8})?|\bbearer\s{1,8})eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"#,
    ),
];

/// Whole words of a variable name that make its value a secret.
const NAME_WORDS: &[&str] = &[
    "TOKEN",
    "TOKENS",
    "SECRET",
    "SECRETS",
    "PASSWORD",
    "PASSWORDS",
    "PASSWD",
    "PASSPHRASE",
    "CREDENTIAL",
    "CREDENTIALS",
    "KEY",
    "KEYS",
    "AUTH",
    "AUTHORIZATION",
    "PRIVATE",
    "BEARER",
];
/// Endings of a joined word (`APIKEY`, `GHTOKEN`) that do the same.
const NAME_SUFFIXES: &[&str] = &[
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "CREDENTIALS",
    "KEY",
];

/// Whether an environment variable name marks its value as a secret. The name is split into words,
/// so `NPM_TOKEN` and `AWS_SECRET_ACCESS_KEY` match and `GIT_AUTHOR_NAME` does not.
fn secret_name(name: &str) -> bool {
    name.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| {
            let word = word.to_ascii_uppercase();
            NAME_WORDS.contains(&word.as_str())
                || NAME_SUFFIXES
                    .iter()
                    .any(|suffix| word.len() > suffix.len() && word.ends_with(suffix))
        })
}

fn credential_config(name: &str) -> bool {
    matches!(
        name,
        ".npmrc" | ".netrc" | ".pgpass" | ".git-credentials" | ".pypirc"
    )
}

/// A proof may carry a repository-relative input name and its fingerprint, not a
/// link target, an external path or the bytes of a protected file.
pub(crate) fn protected_input(path: &str) -> bool {
    path_category(path, false).is_some()
        && !path.contains(['\\', ':', '\u{fffd}'])
        && !path.chars().any(char::is_control)
        && path
            .split('/')
            .all(|part| !matches!(part, "" | "." | ".." | ".git"))
}

/// The class of file name the guard refuses. Its `id` is a fixed word that names the class and
/// never a name: it is what the diagnostics may print.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum PathCategory {
    DockerConfig,
    AwsDir,
    SshDir,
    GnupgDir,
    EnvFile,
    CredentialConfig,
    CredentialsName,
    SshKey,
    KeyMaterial,
    TerraformState,
}

impl PathCategory {
    pub(crate) const ALL: [PathCategory; 10] = [
        PathCategory::DockerConfig,
        PathCategory::AwsDir,
        PathCategory::SshDir,
        PathCategory::GnupgDir,
        PathCategory::EnvFile,
        PathCategory::CredentialConfig,
        PathCategory::CredentialsName,
        PathCategory::SshKey,
        PathCategory::KeyMaterial,
        PathCategory::TerraformState,
    ];

    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::DockerConfig => "docker-config",
            Self::AwsDir => "aws-dir",
            Self::SshDir => "ssh-dir",
            Self::GnupgDir => "gnupg-dir",
            Self::EnvFile => "env-file",
            Self::CredentialConfig => "credential-config",
            Self::CredentialsName => "credentials-name",
            Self::SshKey => "ssh-key",
            Self::KeyMaterial => "key-material",
            Self::TerraformState => "terraform-state",
        }
    }

    fn rule(self) -> &'static str {
        match self {
            Self::DockerConfig => "a Docker config file",
            Self::AwsDir => "an .aws directory",
            Self::SshDir => "an .ssh directory",
            Self::GnupgDir => "a .gnupg directory",
            Self::EnvFile => "an environment file",
            Self::CredentialConfig | Self::CredentialsName => "a credentials file",
            Self::SshKey => "an SSH key",
            Self::KeyMaterial => "a key or certificate file",
            Self::TerraformState => "a Terraform state file",
        }
    }
}

/// Whether `path` names a certificate or key file inside an installed package tree.
pub(crate) fn installed_key_material(path: &str) -> bool {
    path.split('/').any(|part| part == "node_modules")
        && matches!(path_category(path, false), Some(PathCategory::KeyMaterial))
}

/// The class of rule that refuses a file name, or `None`. Directories only match the rules that
/// name one.
pub(crate) fn path_category(path: &str, is_dir: bool) -> Option<PathCategory> {
    let mut docker = false;
    let mut dependency = false;
    for segment in path.split('/') {
        dependency |= segment == "node_modules";
        if docker && segment.eq_ignore_ascii_case("config.json") {
            return Some(PathCategory::DockerConfig);
        }
        if segment.eq_ignore_ascii_case(".aws") {
            return Some(PathCategory::AwsDir);
        }
        if segment.eq_ignore_ascii_case(".ssh") {
            return Some(PathCategory::SshDir);
        }
        if segment.eq_ignore_ascii_case(".gnupg") {
            return Some(PathCategory::GnupgDir);
        }
        docker = segment.eq_ignore_ascii_case(".docker");
    }
    if is_dir {
        return None;
    }
    let basename = path.rsplit('/').next()?;
    let lower;
    let name = if basename.bytes().any(|b| b.is_ascii_uppercase()) {
        lower = basename.to_ascii_lowercase();
        lower.as_str()
    } else {
        basename
    };
    if name == ".env" || name.starts_with(".env.") {
        return Some(PathCategory::EnvFile);
    }
    if credential_config(name) {
        return Some(PathCategory::CredentialConfig);
    }
    // A published package's own source, such as `credentials.d.ts`, is code and not a secret.
    // Holding it kept every build that type-checks it from being planned.
    if name.starts_with("credentials") && !(dependency && is_source_file(name)) {
        return Some(PathCategory::CredentialsName);
    }
    if ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
    {
        return Some(PathCategory::SshKey);
    }
    if [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"]
        .iter()
        .any(|suffix| name.ends_with(suffix))
    {
        return Some(PathCategory::KeyMaterial);
    }
    if name.ends_with(".tfstate") || name.contains(".tfstate.") {
        return Some(PathCategory::TerraformState);
    }
    None
}

fn is_source_file(name: &str) -> bool {
    [
        ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".map",
    ]
    .iter()
    .any(|suffix| name.ends_with(suffix))
}

/// A path rule for a file name, or `None`. Directories only match the rules that name one.
pub(crate) fn path_rule(path: &str, is_dir: bool) -> Option<&'static str> {
    path_category(path, is_dir).map(PathCategory::rule)
}

pub(crate) struct Guard {
    /// Variable names, in the order of the leading patterns of `set`.
    variables: Vec<String>,
    set: RegexSet,
    allow: Vec<Vec<u8>>,
}

impl Guard {
    /// Builds the guard from the variables of a run. `allow` is `STOOP_CAPTURE_ALLOW`, one path
    /// pattern per line; `extra` is `STOOP_SECRET_ENV`, names to treat as secret.
    pub(crate) fn new(
        vars: impl IntoIterator<Item = (String, Vec<u8>)>,
        allow: Option<&str>,
        extra: Option<&str>,
    ) -> Result<Guard, String> {
        let extra: Vec<String> = extra
            .unwrap_or("")
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect();
        let mut vars: Vec<(String, Vec<u8>)> = vars
            .into_iter()
            .filter(|(name, value)| {
                !name.starts_with("STOOP_")
                    && value.len() >= MIN_VALUE
                    && (secret_name(name) || extra.contains(name))
            })
            .collect();
        vars.sort();
        let mut seen = std::collections::HashSet::new();
        vars.retain(|(_, value)| seen.insert(value.clone()));
        if vars.len() > MAX_VARIABLES {
            return Err(format!(
                "{} secret-named environment variables is more than the guard supports",
                vars.len()
            ));
        }
        let mut variables = Vec::with_capacity(vars.len());
        let mut patterns: Vec<String> = Vec::with_capacity(vars.len() + CONTENT_RULES.len());
        for (name, value) in vars {
            let needle = &value[..value.len().min(MAX_NEEDLE)];
            patterns.push(needle.iter().map(|byte| format!("\\x{byte:02X}")).collect());
            variables.push(name);
        }
        patterns.extend(
            CONTENT_RULES
                .iter()
                .map(|(_, pattern)| (*pattern).to_owned()),
        );
        let set = RegexSetBuilder::new(&patterns)
            .unicode(false)
            .build()
            .map_err(|error| format!("the secret guard could not be built: {error}"))?;
        let allow = allow
            .unwrap_or("")
            .lines()
            .map(|line| line.trim_end_matches('\r').trim())
            .filter(|line| !line.is_empty())
            .map(|line| line.as_bytes().to_vec())
            .collect();
        Ok(Guard {
            variables,
            set,
            allow,
        })
    }

    pub(crate) fn from_process_env() -> Result<Guard, String> {
        let vars = std::env::vars_os().filter_map(|(name, value)| {
            Some((name.to_str()?.to_owned(), value.into_encoded_bytes()))
        });
        let allow = std::env::var("STOOP_CAPTURE_ALLOW").ok();
        let extra = std::env::var("STOOP_SECRET_ENV").ok();
        Guard::new(vars, allow.as_deref(), extra.as_deref())
    }

    /// Whether the user allowed this path, or a directory above it, by pattern.
    fn allowed(&self, path: &str) -> bool {
        self.allow.iter().any(|pattern| {
            path.match_indices('/')
                .map(|(index, _)| &path[..index])
                .chain(std::iter::once(path))
                .any(|candidate| crate::ignore::glob(pattern, candidate.as_bytes()))
        })
    }

    /// The reason this path must not be captured by its name, or `None`.
    pub(crate) fn path_refusal(&self, path: &str, is_dir: bool) -> Option<String> {
        self.path_class(path, is_dir)
            .map(|category| format!("it is {}", category.rule()))
    }

    /// The class of rule that refuses this path by its name, or `None` when none applies or the
    /// user allowed the path.
    pub(crate) fn path_class(&self, path: &str, is_dir: bool) -> Option<PathCategory> {
        if self.allowed(path) {
            return None;
        }
        path_category(path, is_dir)
    }

    /// A scanner for one file's bytes, or `None` when the user allowed the path.
    pub(crate) fn scanner(self: &Arc<Self>, path: &str) -> Option<Scanner> {
        (!self.allowed(path)).then(|| Scanner {
            guard: Arc::clone(self),
            carry: Vec::new(),
            window: Vec::new(),
        })
    }

    fn label(&self, index: usize) -> String {
        match self.variables.get(index) {
            Some(name) => format!("it holds the value of ${name}"),
            None => format!(
                "it holds a {}",
                CONTENT_RULES[index - self.variables.len()].0
            ),
        }
    }
}

pub(crate) struct Scanner {
    guard: Arc<Guard>,
    carry: Vec<u8>,
    window: Vec<u8>,
}

impl Scanner {
    /// Scans the next chunk of the file, with the tail of the previous one in front. The reason
    /// names the rule and, for an environment value, the variable, never the value.
    pub(crate) fn feed(&mut self, chunk: &[u8]) -> Option<String> {
        let hay: &[u8] = if self.carry.is_empty() {
            chunk
        } else {
            self.window.clear();
            self.window.extend_from_slice(&self.carry);
            self.window.extend_from_slice(chunk);
            &self.window
        };
        if self.guard.set.is_match(hay) {
            let index = self.guard.set.matches(hay).into_iter().next()?;
            return Some(self.guard.label(index));
        }
        let keep = hay.len().min(CARRY);
        let tail = &hay[hay.len() - keep..];
        // `tail` may borrow `window`, so copy it out before it is cleared on the next call.
        let tail = tail.to_vec();
        self.carry = tail;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard(vars: &[(&str, &str)], allow: Option<&str>, extra: Option<&str>) -> Arc<Guard> {
        Arc::new(
            Guard::new(
                vars.iter()
                    .map(|(name, value)| ((*name).to_owned(), value.as_bytes().to_vec())),
                allow,
                extra,
            )
            .expect("guard builds"),
        )
    }

    fn scan(guard: &Arc<Guard>, path: &str, bytes: &[u8]) -> Option<String> {
        guard.scanner(path)?.feed(bytes)
    }

    /// A planted secret per content rule. Each is assembled here so that no complete credential is
    /// written in this file.
    fn planted() -> Vec<(&'static str, Vec<u8>)> {
        let header = format!("eyJ{}", "hbGciOiJIUzI1NiJ9");
        let jwt = format!(
            "{header}.{}.{}",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "c2lnbmF0dXJlc2lnbmF0dXJl"
        );
        vec![
            (
                "PEM private key",
                format!(
                    "-----BEGIN {} KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n",
                    "RSA PRIVATE"
                )
                .into_bytes(),
            ),
            (
                "PEM private key",
                format!(
                    "-----BEGIN {} KEY-----\r\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU\r\n",
                    "OPENSSH PRIVATE"
                )
                .into_bytes(),
            ),
            (
                "PEM private key",
                format!(
                    "-----BEGIN {} KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123\n",
                    "RSA PRIVATE"
                )
                .into_bytes(),
            ),
            (
                "PEM private key",
                format!(
                    "{{\"key\": \"-----BEGIN {} KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\\n\"}}",
                    "PRIVATE"
                )
                .into_bytes(),
            ),
            (
                "AWS access key id",
                format!("aws_access_key_id = {}{}\n", "AKIA", "IOSFODNN7EXAMPLE").into_bytes(),
            ),
            (
                "GitHub token",
                format!("token: {}{}\n", "ghp_", "a1B2".repeat(9)).into_bytes(),
            ),
            (
                "GitHub token",
                format!("{}{}\n", "github_pat_", "A1b2C3d4E5f6G7h8I9j0K1").into_bytes(),
            ),
            (
                "npm auth token",
                format!(
                    "//registry.example.org/:{}={}\n",
                    "_authToken", "npm_abcdef123456"
                )
                .into_bytes(),
            ),
            (
                "Slack token",
                format!("SLACK={}{}-{}\n", "xox", "b", "1234567890-abcdefghijkl").into_bytes(),
            ),
            (
                "service account private key",
                format!("{{\"{}\": \"{}\"}}", "private_key", "x".repeat(40)).into_bytes(),
            ),
            (
                "bearer token next to a credential key",
                format!("Authorization: Bearer {jwt}\n").into_bytes(),
            ),
            (
                "bearer token next to a credential key",
                format!("{{\"access_token\": \"{jwt}\"}}").into_bytes(),
            ),
        ]
    }

    #[test]
    fn every_content_rule_refuses_its_secret_and_names_the_rule() {
        let g = guard(&[], None, None);
        for (rule, bytes) in planted() {
            let reason =
                scan(&g, "dist/a.txt", &bytes).unwrap_or_else(|| panic!("{rule} not found"));
            assert!(reason.contains(rule), "{reason}");
        }
    }

    #[test]
    fn the_same_files_without_the_secret_are_captured() {
        let g = guard(&[], None, None);
        for benign in [
            "aws_access_key_id = ${AWS_ACCESS_KEY_ID}\n",
            "//registry.example.org/:_authToken=${NPM_TOKEN}\n",
            "//registry.example.org/:_authToken=\"${NPM_TOKEN}\"\n",
            "token: ghp_\n",
            "Authorization: Bearer <token>\n",
            "-----BEGIN CERTIFICATE-----\nMIIE\n",
            "-----BEGIN PUBLIC KEY-----\nMIIB\n",
            // The marker as text in a program or a document: no key body follows it.
            "const HEADER: &str = \"-----BEGIN PRIVATE KEY-----\";\n",
            "-----BEGIN RSA PRIVATE KEY-----\n-----END RSA PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY-----\0-----END PRIVATE KEY-----\0",
            "-----BEGIN PRIVATE KEY----- is where a key starts\n",
            "-----BEGIN PRIVATE KEY-----\nMIIE\n",
            "{\"private_key\": \"\"}",
            "xoxb-short\n",
            "AKIAshort\n",
            "pub const GREETING: &str = \"hello, world\";\n",
        ] {
            assert_eq!(scan(&g, "dist/a.txt", benign.as_bytes()), None, "{benign}");
        }
    }

    #[test]
    fn a_secret_split_at_every_offset_is_still_found() {
        let g = guard(&[("NPM_TOKEN", "s3cr3t-value-0123456789")], None, None);
        let mut planted = planted();
        planted.push((
            "NPM_TOKEN",
            b"before s3cr3t-value-0123456789 after".to_vec(),
        ));
        for (rule, bytes) in planted {
            for split in 1..bytes.len() {
                let mut scanner = g.scanner("dist/a.txt").expect("not allowed");
                let found = scanner
                    .feed(&bytes[..split])
                    .or_else(|| scanner.feed(&bytes[split..]));
                assert!(found.is_some(), "{rule} split at {split}");
            }
        }
    }

    #[test]
    fn a_secret_after_a_long_clean_stretch_is_found() {
        let g = guard(&[("DEPLOY_PASSWORD", "hunter2hunter2")], None, None);
        let mut scanner = g.scanner("dist/a.bin").expect("not allowed");
        let clean = vec![b'x'; 64 * 1024];
        for _ in 0..4 {
            assert_eq!(scanner.feed(&clean), None);
        }
        let mut tail = vec![b'x'; 10];
        tail.extend_from_slice(b"hunter2hunter2");
        assert!(scanner
            .feed(&tail)
            .is_some_and(|reason| reason.contains("$DEPLOY_PASSWORD")));
    }

    #[test]
    fn environment_values_match_by_variable_name_words() {
        let value = "0123456789abcdef";
        for (name, secret) in [
            ("GITHUB_TOKEN", true),
            ("NPM_TOKEN", true),
            ("AWS_SECRET_ACCESS_KEY", true),
            ("DB_PASSWORD", true),
            ("PRIVATE_KEY_PATH", true),
            ("STRIPEAPIKEY", true),
            ("GHTOKEN", true),
            ("npm_config__auth", true),
            ("SSH_AUTH_SOCK", true),
            ("GIT_AUTHOR_NAME", false),
            ("KEYBOARD", false),
            ("HOME", false),
            ("PATH", false),
            ("STOOP_SECRET_ENV", false),
        ] {
            let g = guard(&[(name, value)], None, None);
            let found = scan(&g, "dist/a.txt", format!("x {value} y").as_bytes());
            assert_eq!(found.is_some(), secret, "{name}");
            if let Some(reason) = found {
                assert!(reason.contains(&format!("${name}")), "{reason}");
                assert!(
                    !reason.contains(value),
                    "the value must never be printed: {reason}"
                );
            }
        }
    }

    #[test]
    fn a_short_value_a_stoop_variable_and_a_clean_file_are_not_secrets() {
        let g = guard(&[("DB_PASSWORD", "short")], None, None);
        assert_eq!(scan(&g, "dist/a.txt", b"short short short"), None);
        let g = guard(&[("NPM_TOKEN", "s3cr3t-value-0123456789")], None, None);
        assert_eq!(scan(&g, "dist/a.txt", b"nothing to see"), None);
    }

    #[test]
    fn stoop_secret_env_adds_names_and_a_long_value_matches_by_its_prefix() {
        let long = format!("{}{}", "p".repeat(300), "tail");
        let g = guard(
            &[("BUILD_FLAVOUR", &long)],
            None,
            Some("BUILD_FLAVOUR, OTHER"),
        );
        assert!(scan(&g, "dist/a.txt", long.as_bytes()).is_some());
        let g = guard(&[("BUILD_FLAVOUR", &long)], None, None);
        assert_eq!(
            scan(&g, "dist/a.txt", long.as_bytes()),
            None,
            "not named, not secret"
        );
    }

    #[test]
    fn non_utf8_values_are_matched_as_bytes() {
        let value = vec![0xFF, 0xFE, b'k', b'e', b'y', 0x00, 0x80, b'z', b'z'];
        let g = Arc::new(
            Guard::new([("MY_SECRET".to_owned(), value.clone())], None, None).expect("builds"),
        );
        let mut haystack = b"aa".to_vec();
        haystack.extend_from_slice(&value);
        assert!(g
            .scanner("dist/a.bin")
            .expect("scanner")
            .feed(&haystack)
            .is_some());
    }

    #[test]
    fn path_rules_name_files_and_directories_that_hold_secrets() {
        let g = guard(&[], None, None);
        for path in [
            ".env",
            "app/.env.production",
            ".npmrc",
            "a/.netrc",
            "keys/server.pem",
            "keys/tls.KEY",
            "home/id_rsa",
            "home/id_ed25519.pub",
            "infra/terraform.tfstate",
            "infra/terraform.tfstate.backup",
            "dist/credentials.json",
            "dist/.aws/config",
            "dist/.docker/config.json",
            "dist/.ssh/known_hosts",
        ] {
            assert!(g.path_refusal(path, false).is_some(), "{path}");
        }
        for path in [
            "dist/app.js",
            "src/environment.ts",
            ".environment",
            "app/.env/bin/activate",
            "dist/keyboard.js",
            "docs/id.md",
            ".docker/daemon.json",
        ] {
            assert_eq!(g.path_refusal(path, false), None, "{path}");
        }
        assert!(g.path_refusal("dist/.aws", true).is_some());
        assert_eq!(
            g.path_refusal("app/.env", true),
            None,
            "a directory named .env is a virtualenv"
        );
    }

    #[test]
    fn dependency_source_named_credentials_is_not_a_secret() {
        for path in [
            "node_modules/.pnpm/a@1.0.0/node_modules/a/build/src/auth/credentials.d.ts",
            "app/node_modules/a/credentials.js",
            "node_modules/a/credentials.d.ts.map",
        ] {
            assert_eq!(path_category(path, false), None, "{path}");
        }
        for path in [
            "node_modules/a/credentials.json",
            "node_modules/a/credentials",
            "node_modules/a/.env",
            "src/credentials.ts",
            "credentials.py",
        ] {
            assert!(path_category(path, false).is_some(), "{path}");
        }
    }

    #[test]
    fn every_path_rule_has_a_category_word_that_names_no_file() {
        let g = guard(&[], None, None);
        let cases = [
            (
                "dist/.docker/config.json",
                false,
                PathCategory::DockerConfig,
            ),
            ("dist/.aws/config", false, PathCategory::AwsDir),
            ("dist/.ssh/known_hosts", false, PathCategory::SshDir),
            ("dist/.gnupg", true, PathCategory::GnupgDir),
            ("app/.env.production", false, PathCategory::EnvFile),
            ("a/.netrc", false, PathCategory::CredentialConfig),
            (
                "dist/credentials.json",
                false,
                PathCategory::CredentialsName,
            ),
            ("home/id_ed25519.pub", false, PathCategory::SshKey),
            ("keys/tls.KEY", false, PathCategory::KeyMaterial),
            (
                "infra/terraform.tfstate.backup",
                false,
                PathCategory::TerraformState,
            ),
        ];
        let mut seen = std::collections::BTreeSet::new();
        for (path, is_dir, category) in cases {
            assert_eq!(g.path_class(path, is_dir), Some(category), "{path}");
            assert_eq!(
                g.path_refusal(path, is_dir),
                path_rule(path, is_dir).map(|rule| format!("it is {rule}")),
                "{path}"
            );
            seen.insert(category);
        }
        assert_eq!(
            seen.len(),
            PathCategory::ALL.len(),
            "a category has no case"
        );
        for category in PathCategory::ALL {
            let id = category.id();
            assert!(
                id.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
                "{id}"
            );
        }
        let ids: std::collections::BTreeSet<_> = PathCategory::ALL.iter().map(|c| c.id()).collect();
        assert_eq!(ids.len(), PathCategory::ALL.len(), "ids are distinct");
        // The allow list exempts a path from its category as it does from its refusal.
        let allowing = guard(&[], Some("keys/**"), None);
        assert_eq!(allowing.path_class("keys/tls.KEY", false), None);
    }

    #[test]
    fn an_allowed_path_is_exempt_from_every_rule_and_only_that_path() {
        let allow = "dist/fixtures/.env.example\ndist/keys/**\n\r\n";
        let g = guard(
            &[("NPM_TOKEN", "s3cr3t-value-0123456789")],
            Some(allow),
            None,
        );
        assert_eq!(g.path_refusal("dist/fixtures/.env.example", false), None);
        assert!(
            g.scanner("dist/fixtures/.env.example").is_none(),
            "no scan for an allowed file"
        );
        assert!(g.path_refusal("dist/fixtures/.env.other", false).is_some());
        assert_eq!(g.path_refusal("dist/keys/a/server.pem", false), None);
        assert!(scan(&g, "dist/fixtures/other.txt", b"s3cr3t-value-0123456789").is_some());
        let dir = guard(&[], Some("dist/keys"), None);
        assert_eq!(
            dir.path_refusal("dist/keys/server.pem", false),
            None,
            "a directory covers what is below it"
        );
    }

    #[test]
    fn too_many_secret_variables_refuse_to_build() {
        let vars: Vec<(String, Vec<u8>)> = (0..300)
            .map(|index| {
                (
                    format!("SECRET_{index}"),
                    format!("value-number-{index:04}").into_bytes(),
                )
            })
            .collect();
        assert!(Guard::new(vars, None, None).is_err());
    }
}

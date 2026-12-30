//! Verification of observed native bytes against a committed npm package integrity.
use std::collections::{BTreeSet, HashMap};
use std::io::{self, Read};
use std::path::Path;
use std::time::{Duration, Instant};

const ARCHIVE_LIMIT: u64 = 64 * 1024 * 1024;
const CONTENT_LIMIT: u64 = 256 * 1024 * 1024;

/// Check each observed file against the package archive named by the committed pnpm lock.
pub(super) fn verify(
    repo: &Path,
    reports: &BTreeSet<String>,
    target: Option<&str>,
    workflow: &serde_json::Value,
    job_name: &str,
    leg: &crate::ci::model::Leg,
    index: usize,
) -> Result<BTreeSet<String>, String> {
    use crate::gittree::{Entry, GitTree};

    let mut tree = GitTree::load(repo, "HEAD").map_err(|e| e.0)?;
    let job = &workflow["jobs"][job_name];
    root_install(workflow, job, leg, index)?;
    for path in ["package.json", "pnpm-workspace.yaml", ".npmrc"] {
        let Some(Entry::Blob { oid, .. }) = tree.entry(path) else {
            continue;
        };
        let oid = oid.clone();
        tree.ensure_present(std::slice::from_ref(&oid))
            .map_err(|e| e.0)?;
        let bytes = tree.blob_bounded(&oid, 4 * 1024 * 1024).map_err(|e| e.0)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| "invalid package configuration")?;
        if unsupported_config(path, text)? {
            return Err(format!(
                "unsupported native package configuration in {path}"
            ));
        }
    }
    let Some(Entry::Blob { oid, .. }) = tree.entry("pnpm-lock.yaml") else {
        return Err("native package verification requires a committed pnpm lockfile".into());
    };
    let oid = oid.clone();
    tree.ensure_present(std::slice::from_ref(&oid))
        .map_err(|e| e.0)?;
    let bytes = tree.blob_bounded(&oid, ARCHIVE_LIMIT).map_err(|e| e.0)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "native lockfile is not UTF-8")?;
    let documents =
        yaml_rust2::YamlLoader::load_from_str(text).map_err(|_| "cannot parse native lockfile")?;
    let [lock] = documents.as_slice() else {
        return Err("unsupported native lockfile".into());
    };
    if lock["lockfileVersion"].as_str() != Some("9.0") {
        return Err("unsupported native lockfile version".into());
    }
    let (os, arch) = super::host();
    let platform = format!("{os}/{arch}");
    let mut archives = HashMap::new();
    let mut verified = BTreeSet::new();
    for report in reports {
        let mut fields = report.split('\t');
        let (Some("native"), Some(hash), Some(label), Some(path), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err("invalid native report".into());
        };
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid native hash".into());
        }
        let relative = Path::new(path)
            .strip_prefix(repo)
            .map_err(|_| "native path is outside the checkout")?;
        if !relative
            .components()
            .any(|part| part.as_os_str() == "node_modules")
        {
            return Err("native path is outside an installed package".into());
        }
        let (package, version) = label
            .rsplit_once('@')
            .ok_or("invalid native package label")?;
        if version.is_empty()
            || !version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
        {
            return Err("invalid native package version".into());
        }
        let host =
            crate::ci::portable::sibling(package, &platform).ok_or("unsupported native package")?;
        if !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'/' | b'-' | b'.' | b'_'))
        {
            return Err("invalid native package".into());
        }
        let target = crate::ci::portable::sibling(package, target.ok_or("unknown native target")?)
            .ok_or("unsupported native target")?;
        pnpm_relationship(lock, relative, package, &host, &target, version)?;
        let target_entry = &lock["packages"][format!("{target}@{version}").as_str()];
        target_entry["resolution"]["integrity"]
            .as_str()
            .filter(|value| valid_integrity(value))
            .ok_or("native target has no supported integrity")?;
        let arch = match leg.platform.as_deref() {
            Some("linux/x86_64") => "x64",
            Some("linux/aarch64") => "arm64",
            _ => return Err("unsupported native target platform".into()),
        };
        let includes = |field: &yaml_rust2::Yaml, value: &str| {
            field
                .as_vec()
                .is_some_and(|items| items.iter().any(|item| item.as_str() == Some(value)))
        };
        if !includes(&target_entry["os"], "linux") || !includes(&target_entry["cpu"], arch) {
            return Err("native target platform metadata does not match CI".into());
        }

        let key = format!("{host}@{version}");
        let integrity = lock["packages"][key.as_str()]["resolution"]["integrity"]
            .as_str()
            .ok_or("native package has no committed integrity")?;
        if !archives.contains_key(integrity) {
            let name = host.rsplit('/').next().ok_or("invalid native package")?;
            let url = format!("https://registry.npmjs.org/{host}/-/{name}-{version}.tgz");
            let mut data = Vec::new();
            let status = crate::http::request(
                crate::http::Request {
                    executable: Path::new("/usr/bin/curl"),
                    method: "GET",
                    url: &url,
                    headers: &[],
                    body: crate::http::Body::Empty,
                    max_response: ARCHIVE_LIMIT,
                    deadline: Instant::now() + Duration::from_secs(30),
                },
                &mut data,
            )
            .map_err(|e| e.to_string())?;
            if status != 200 {
                return Err(format!("native package registry returned {status}"));
            }
            archives.insert(integrity.to_owned(), data);
        }
        if !archive_has(&archives[integrity], integrity, hash)? {
            return Err(format!("observed native bytes do not match {key}"));
        }
        let relative = relative.to_str().ok_or("native path is not UTF-8")?;
        verified.insert(format!("native\t{hash}\t{label}\t{relative}\t{integrity}"));
    }
    Ok(verified)
}

/// Re-check the signed archive identity and package relationship against the
/// planner's committed tree. This does not by itself admit a native pass.
pub(in crate::ci) fn revalidate(
    tree: &mut crate::gittree::GitTree,
    workflow: &serde_json::Value,
    job: &str,
    leg: &crate::ci::model::Leg,
    index: usize,
    statement: &crate::signed::Statement,
) -> Result<(), String> {
    use crate::gittree::Entry;
    root_install(workflow, &workflow["jobs"][job], leg, index)?;
    for path in ["package.json", "pnpm-workspace.yaml", ".npmrc"] {
        if let Some(Entry::Blob { oid, .. }) = tree.entry(path) {
            let oid = oid.clone();
            tree.ensure_present(std::slice::from_ref(&oid))
                .map_err(|e| e.0)?;
            let bytes = tree.blob_bounded(&oid, 4 * 1024 * 1024).map_err(|e| e.0)?;
            let text = std::str::from_utf8(&bytes).map_err(|_| "invalid package configuration")?;
            if unsupported_config(path, text)? {
                return Err(format!(
                    "unsupported native package configuration in {path}"
                ));
            }
        }
    }
    let Some(Entry::Blob { oid, .. }) = tree.entry("pnpm-lock.yaml") else {
        return Err("native package verification requires a committed pnpm lockfile".into());
    };
    let oid = oid.clone();
    tree.ensure_present(std::slice::from_ref(&oid))
        .map_err(|e| e.0)?;
    let bytes = tree.blob_bounded(&oid, ARCHIVE_LIMIT).map_err(|e| e.0)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "native lockfile is not UTF-8")?;
    let documents =
        yaml_rust2::YamlLoader::load_from_str(text).map_err(|_| "cannot parse native lockfile")?;
    let [lock] = documents.as_slice() else {
        return Err("unsupported native lockfile".into());
    };
    if lock["lockfileVersion"].as_str() != Some("9.0") {
        return Err("unsupported native lockfile version".into());
    }
    let host_platform = format!("{}/{}", statement.os, statement.arch);
    let target_platform = leg.platform.as_deref().ok_or("unknown native target")?;
    for report in &statement.native {
        let mut fields = report.split('\t');
        let (Some("native"), Some(hash), Some(label), Some(path), Some(integrity), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err("invalid signed native report".into());
        };
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid signed native hash".into());
        }
        let (package, version) = label
            .rsplit_once('@')
            .ok_or("invalid native package label")?;
        let host = crate::ci::portable::sibling(package, &host_platform)
            .ok_or("unsupported native package")?;
        let target = crate::ci::portable::sibling(package, target_platform)
            .ok_or("unsupported native target")?;
        pnpm_relationship(lock, Path::new(path), package, &host, &target, version)?;
        let host_key = format!("{host}@{version}");
        if lock["packages"][host_key.as_str()]["resolution"]["integrity"].as_str()
            != Some(integrity)
        {
            return Err("signed native integrity differs from the committed lockfile".into());
        }
        let target_key = format!("{target}@{version}");
        let target_entry = &lock["packages"][target_key.as_str()];
        target_entry["resolution"]["integrity"]
            .as_str()
            .filter(|value| valid_integrity(value))
            .ok_or("native target has no supported integrity")?;
        let arch = match target_platform {
            "linux/x86_64" => "x64",
            "linux/aarch64" => "arm64",
            _ => return Err("unsupported native target platform".into()),
        };
        let contains = |value: &yaml_rust2::Yaml, text: &str| {
            value
                .as_vec()
                .is_some_and(|values| values.iter().any(|value| value.as_str() == Some(text)))
        };
        if !contains(&target_entry["os"], "linux") || !contains(&target_entry["cpu"], arch) {
            return Err("native target platform metadata does not match CI".into());
        }
    }
    Ok(())
}

fn valid_integrity(value: &str) -> bool {
    let Some(encoded) = value.strip_prefix("sha512-") else {
        return false;
    };
    let Some(unpadded) = encoded.strip_suffix("==") else {
        return false;
    };
    let urlsafe = unpadded.replace('+', "-").replace('/', "_");
    crate::pass::decode_chunk(&urlsafe)
        .is_ok_and(|bytes| bytes.len() == 64 && crate::signed::base64(&bytes) == encoded)
}

fn unsupported_config(path: &str, text: &str) -> Result<bool, String> {
    fn bad_key(key: &str, false_value: bool) -> bool {
        key.eq_ignore_ascii_case("supportedArchitectures")
            || key.eq_ignore_ascii_case("omit")
            || key.eq_ignore_ascii_case("optional") && false_value
    }
    fn json_has(value: &serde_json::Value) -> bool {
        match value {
            serde_json::Value::Object(map) => map.iter().any(|(key, value)| {
                bad_key(key, value == &serde_json::Value::Bool(false)) || json_has(value)
            }),
            serde_json::Value::Array(items) => items.iter().any(json_has),
            _ => false,
        }
    }
    fn yaml_has(value: &yaml_rust2::Yaml) -> bool {
        match value {
            yaml_rust2::Yaml::Hash(map) => map.iter().any(|(key, value)| {
                key.as_str()
                    .is_some_and(|key| bad_key(key, value.as_bool() == Some(false)))
                    || yaml_has(value)
            }),
            yaml_rust2::Yaml::Array(items) => items.iter().any(yaml_has),
            _ => false,
        }
    }
    match path {
        "package.json" => serde_json::from_str(text)
            .map(|value| json_has(&value))
            .map_err(|_| "invalid package.json".into()),
        "pnpm-workspace.yaml" => {
            let documents = yaml_rust2::YamlLoader::load_from_str(text)
                .map_err(|_| "invalid pnpm-workspace.yaml")?;
            if documents.len() != 1 {
                return Err("invalid pnpm-workspace.yaml".into());
            }
            Ok(yaml_has(&documents[0]))
        }
        ".npmrc" => Ok(text.lines().any(|line| {
            let line = line.trim();
            if line.starts_with(['#', ';']) {
                return false;
            }
            let Some((key, value)) = line.split_once('=') else {
                return false;
            };
            bad_key(key.trim(), value.trim().eq_ignore_ascii_case("false"))
        })),
        _ => Err("unsupported package configuration file".into()),
    }
}

/// Admit only an unconditionally executed root pnpm install with a small set of
/// literal options. Other steps mentioning a package install make it ambiguous.
fn root_install(
    workflow: &serde_json::Value,
    job: &serde_json::Value,
    leg: &crate::ci::model::Leg,
    index: usize,
) -> Result<(), String> {
    fn config_env(value: &serde_json::Value) -> bool {
        match value {
            serde_json::Value::Object(map) => map.iter().any(|(key, value)| {
                let key = key.to_ascii_lowercase();
                key.starts_with("npm_config_")
                    || key.starts_with("pnpm_config_")
                    || config_env(value)
            }),
            serde_json::Value::Array(values) => values.iter().any(config_env),
            _ => false,
        }
    }
    if config_env(&workflow["env"]) || config_env(job) {
        return Err("native installation uses package manager environment configuration".into());
    }
    if !workflow["defaults"]["run"]["working-directory"].is_null()
        || !job["defaults"]["run"]["working-directory"].is_null()
    {
        return Err("native installation has a working directory override".into());
    }
    let (steps, at) =
        crate::ci::runner::command_step(job, leg, index).ok_or("cannot locate native command")?;
    let mut installs = 0;
    for step in &steps[..at] {
        let Some(raw) = step["run"].as_str() else {
            continue;
        };
        if crate::ci::model::setup_condition_false(&step["if"], &leg.value) {
            continue;
        }
        let mentions_install = raw.contains("pnpm") && raw.contains("install")
            || raw.contains("npm") && raw.contains("ci");
        if !mentions_install {
            continue;
        }
        // This generated loop installs npm services outside the root pnpm workspace.
        if raw.trim()
            == "for dir in $NPM_CI_DIRS; do npm ci --prefix \"$dir\" --ignore-scripts; done"
            && step["env"]["NPM_CI_DIRS"].as_str()
                == Some("${{ join(matrix.leg.setup.npmCi, ' ') }}")
        {
            let dirs = leg.value["leg"]["setup"]["npmCi"]
                .as_array()
                .ok_or("unresolved nested npm install directories")?;
            if dirs.iter().any(|dir| {
                dir.as_str().is_none_or(|dir| {
                    dir.is_empty()
                        || dir.split('/').any(|part| {
                            part.is_empty()
                                || part == "."
                                || part == ".."
                                || !part.bytes().all(|b| {
                                    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
                                })
                        })
                })
            }) {
                return Err("unsupported nested npm install directory".into());
            }
            continue;
        }
        if !step["working-directory"].is_null() && raw.contains("npm ci") && !raw.contains("pnpm") {
            continue;
        }
        if !step["working-directory"].is_null()
            || !crate::ci::runner::surely_runs(&step["if"], &leg.value)
            || !matches!(
                step["continue-on-error"],
                serde_json::Value::Null | serde_json::Value::Bool(false)
            )
        {
            return Err("native installation is conditional or not at the repository root".into());
        }
        let script = crate::gha::matrix::render(raw, &leg.value)
            .map_err(|_| "cannot resolve native install command")?;
        let mut words = script.split_whitespace();
        if words.next() != Some("pnpm") || words.next() != Some("install") {
            return Err("unsupported native install command".into());
        }
        while let Some(word) = words.next() {
            match word {
                "--frozen-lockfile" | "-r" | "--ignore-scripts" | "--prefer-offline"
                | "--offline" | "--silent" | "--no-audit" | "--no-fund" => {}
                "--filter" | "-F" => {
                    let filter = words.next().ok_or("missing native install filter")?;
                    let filter = if filter.starts_with('"') {
                        filter
                            .strip_prefix('"')
                            .and_then(|text| text.strip_suffix('"'))
                            .ok_or("unsupported native install filter")?
                    } else {
                        filter
                    };
                    if filter.is_empty()
                        || !filter.bytes().all(|b| {
                            b.is_ascii_alphanumeric()
                                || matches!(b, b'@' | b'/' | b'*' | b'.' | b'_' | b'-')
                        })
                    {
                        return Err("unsupported native install filter".into());
                    }
                }
                _ => return Err("unsupported native install option".into()),
            }
        }
        installs += 1;
    }
    if installs != 1 {
        return Err("native recording requires exactly one root pnpm install".into());
    }
    Ok(())
}

/// Require the observed file to belong to the exact pnpm store package, and require
/// every parent snapshot that can install the host build to install its target too.
fn pnpm_relationship(
    lock: &yaml_rust2::Yaml,
    path: &Path,
    owner: &str,
    host: &str,
    target: &str,
    version: &str,
) -> Result<(), String> {
    let mut expected = vec!["node_modules".to_owned(), ".pnpm".to_owned()];
    expected.push(format!("{}@{version}", owner.replace('/', "+")));
    expected.push("node_modules".into());
    expected.extend(owner.split('/').map(str::to_owned));
    let components = path
        .components()
        .map(|part| part.as_os_str().to_str())
        .collect::<Option<Vec<_>>>()
        .ok_or("native package path is not UTF-8")?;
    if components.len() <= expected.len()
        || !components
            .iter()
            .zip(&expected)
            .all(|(actual, expected)| *actual == expected)
        || components.iter().any(|part| matches!(*part, "." | ".."))
    {
        return Err("native package path does not match its label and version".into());
    }
    let importers = lock["importers"]
        .as_hash()
        .ok_or("missing pnpm importers")?;
    for importer in importers.values() {
        for group in ["dependencies", "devDependencies", "optionalDependencies"] {
            if !matches!(importer[group][host], yaml_rust2::Yaml::BadValue) {
                return Err("native host build is a direct importer dependency".into());
            }
        }
    }
    let snapshots = lock["snapshots"]
        .as_hash()
        .ok_or("missing pnpm snapshots")?;
    let mut found = false;
    let mut owner_found = owner == host;
    for (key, snapshot) in snapshots {
        let optional = &snapshot["optionalDependencies"];
        let host_version = optional[host].as_str();
        if let Some(host_version) = host_version {
            if optional[target].as_str() != Some(host_version) {
                return Err("native host and target are not paired under every parent".into());
            }
            if host_version == version {
                found = true;
                if key.as_str() == Some(format!("{owner}@{version}").as_str()) {
                    owner_found = true;
                }
            }
        }
    }
    if !found || !owner_found {
        return Err("native host has no parent snapshot".into());
    }
    Ok(())
}

/// The integrity authenticates the compressed archive, not its unpacked files.
/// Only a regular archive member with the observed bytes is accepted.
fn archive_has(archive: &[u8], integrity: &str, expected: &str) -> Result<bool, String> {
    if archive.len() as u64 > ARCHIVE_LIMIT || !integrity.starts_with("sha512-") {
        return Err("native package integrity is unsupported".into());
    }
    let digest = ring::digest::digest(&ring::digest::SHA512, archive);
    if format!("sha512-{}", crate::signed::base64(digest.as_ref())) != integrity {
        return Err("native package archive integrity does not match the lockfile".into());
    }
    let decoder = flate2::read::GzDecoder::new(archive);
    let mut tar = tar::Archive::new(decoder.take(CONTENT_LIMIT + 1));
    let mut found = false;
    let mut total = 0_u64;
    for entry in tar
        .entries()
        .map_err(|_| "invalid native package archive")?
    {
        let mut entry = entry.map_err(|_| "invalid native package archive")?;
        let size = entry.size();
        total = total
            .checked_add(size)
            .ok_or("native package is too large")?;
        if total > CONTENT_LIMIT {
            return Err("native package is too large".into());
        }
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let mut hasher = blake3::Hasher::new();
        io::copy(&mut entry, &mut hasher).map_err(|_| "invalid native package member")?;
        found |= hasher.finalize().to_hex().as_str() == expected;
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn fixture() -> (Vec<u8>, String) {
        let gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut tar = tar::Builder::new(gzip);
        let data = b"native release bytes";
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        tar.append_data(&mut header, "package/bin/native", &data[..])
            .unwrap();
        let mut gzip = tar.into_inner().unwrap();
        gzip.flush().unwrap();
        let archive = gzip.finish().unwrap();
        let digest = ring::digest::digest(&ring::digest::SHA512, &archive);
        let integrity = format!("sha512-{}", crate::signed::base64(digest.as_ref()));
        (archive, integrity)
    }

    #[test]
    fn planner_revalidates_signed_native_integrity_and_parent() {
        use serde_json::json;
        use std::process::Command;
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "stoop-native-plan-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(dir.clone());
        let git = |args: &[&str]| {
            assert!(Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(args)
                .status()
                .unwrap()
                .success());
        };
        git(&["init", "-q"]);
        git(&["config", "user.name", "Test"]);
        git(&["config", "user.email", "test@example.invalid"]);
        let integrity = format!("sha512-{}", crate::signed::base64(&[0; 64]));
        let lock = format!("lockfileVersion: '9.0'\nimporters:\n  .: {{}}\npackages:\n  '@esbuild/darwin-arm64@1.2.3':\n    resolution: {{integrity: {integrity}}}\n  '@esbuild/linux-x64@1.2.3':\n    resolution: {{integrity: {integrity}}}\n    os: [linux]\n    cpu: [x64]\nsnapshots:\n  esbuild@1.2.3:\n    optionalDependencies:\n      '@esbuild/darwin-arm64': 1.2.3\n      '@esbuild/linux-x64': 1.2.3\n");
        std::fs::write(dir.join("pnpm-lock.yaml"), &lock).unwrap();
        git(&["add", "pnpm-lock.yaml"]);
        git(&["commit", "-qm", "fixture"]);
        let leg = crate::ci::model::Leg {
            key: String::new(),
            commands: vec!["command".into()],
            unresolved: None,
            digest: None,
            platform: Some("linux/x86_64".into()),
            name: String::new(),
            dimension: None,
            value: json!({}),
            runner: String::new(),
            declared_runner_class: None,
            steps: vec!["Test".into()],
            identities: vec![],
            directories: vec![],
            max_ages: vec![],
            ignores: vec![],
            restore_safe: false,
            scripts: vec![],
        };
        let workflow = json!({"jobs":{"test":{"steps":[{"run":"pnpm install --frozen-lockfile"},{"name":"Test","run":"stoop sh -- echo ok"}]}}});
        let mut statement = crate::signed::Statement {
            schema: String::new(), repository: String::new(), workflow: String::new(),
            recipient: String::new(), public_key: String::new(), signer: String::new(),
            leg: String::new(), key: String::new(), environment: String::new(),
            os: "macos".into(), arch: "aarch64".into(), guards: None, tools: Default::default(),
            native: vec![format!("native\t{}\tesbuild@1.2.3\tnode_modules/.pnpm/esbuild@1.2.3/node_modules/esbuild/bin/esbuild\t{integrity}", "a".repeat(64))],
            proof_version: 0, proof_blake3: String::new(), commit: String::new(),
            started_ns: 0, finished_ns: 0, passed: true,
        };
        let mut tree = crate::gittree::GitTree::load(&dir, "HEAD").unwrap();
        assert!(revalidate(&mut tree, &workflow, "test", &leg, 0, &statement).is_ok());
        let original = statement.native[0].clone();
        statement.native[0] = statement.native[0].replace(
            &integrity,
            &format!("sha512-{}", crate::signed::base64(&[1; 64])),
        );
        assert!(revalidate(&mut tree, &workflow, "test", &leg, 0, &statement).is_err());
        statement.native[0] =
            original.replace("\tesbuild@1.2.3\t", "\t@rollup/rollup-darwin-arm64@1.2.3\t");
        assert!(revalidate(&mut tree, &workflow, "test", &leg, 0, &statement).is_err());
    }

    #[test]
    fn root_install_rejects_unsupported_options_and_configuration() {
        use serde_json::{json, Value};
        let leg = crate::ci::model::Leg {
            key: String::new(),
            commands: vec!["command".into()],
            unresolved: None,
            digest: None,
            platform: Some("linux/x86_64".into()),
            name: String::new(),
            dimension: None,
            value: json!({}),
            runner: String::new(),
            declared_runner_class: None,
            steps: vec!["Test".into()],
            identities: vec![],
            directories: vec![],
            max_ages: vec![],
            ignores: vec![],
            restore_safe: false,
            scripts: vec![],
        };
        let check = |install: &str, extra: Value| {
            let job = json!({"steps": [{"run": install}, {"name": "Test", "run": "stoop sh -- echo ok"}], "env": extra});
            root_install(&json!({}), &job, &leg, 0)
        };
        assert!(check("pnpm install --frozen-lockfile", json!({})).is_ok());
        assert!(check("pnpm install --no-optional", json!({})).is_err());
        assert!(check("pnpm install --filter web", json!({})).is_ok());
        assert!(check("pnpm install --dir elsewhere", json!({})).is_err());
        assert!(check(
            "pnpm install --frozen-lockfile",
            json!({"npm_config_omit": "optional"})
        )
        .is_err());
        assert!(check("pnpm install; echo ok", json!({})).is_err());
        assert!(unsupported_config(
            "pnpm-workspace.yaml",
            "supportedArchitectures:\n  os: [current, linux]"
        )
        .unwrap());
        assert!(unsupported_config(".npmrc", "optional=false").unwrap());
        assert!(unsupported_config(".npmrc", "optional = false").unwrap());
        assert!(unsupported_config(".npmrc", "omit=optional").unwrap());
        assert!(!unsupported_config(
            "pnpm-workspace.yaml",
            "# omit the peer\npackages:\n  - apps/*\n"
        )
        .unwrap());
        let mut leg = leg;
        leg.value = json!({"leg":{"setup":{"install":"closure","npmCi":[]},"installArgs":"--filter \"@phoneware/lens-server...\" --filter \".\""}});
        let job = json!({"steps":[
            {"name":"Install","if":"${{ matrix.leg.setup.install != 'none' }}","shell":"bash -e {0}","run":"pnpm install --frozen-lockfile ${{ matrix.leg.installArgs }}"},
            {"name":"Install the leg's npm services","if":"${{ matrix.leg.setup.npmCi[0] != null }}","shell":"bash -e {0}","env":{"NPM_CI_DIRS":"${{ join(matrix.leg.setup.npmCi, ' ') }}"},"run":"for dir in $NPM_CI_DIRS; do npm ci --prefix \"$dir\" --ignore-scripts; done"},
            {"name":"Test","run":"stoop sh -- echo ok"}
        ]});
        assert!(root_install(&json!({}), &job, &leg, 0).is_ok());
        leg.value["leg"]["setup"]["npmCi"] = json!(["services/netsapiens-mcp-mars"]);
        assert!(root_install(&json!({}), &job, &leg, 0).is_ok());
        leg.value["leg"]["installArgs"] = json!("--no-optional");
        assert!(root_install(&json!({}), &job, &leg, 0).is_err());
        leg.value["leg"]["setup"]["install"] = json!("none");
        assert!(root_install(&json!({}), &job, &leg, 0).is_err());
        leg.value["leg"]["setup"]["install"] = json!("closure");
        leg.value["leg"]["installArgs"] = json!("--filter \"@phoneware/lens-server...\"");
        leg.value["leg"]["setup"]["npmCi"] = json!(["."]);
        assert!(root_install(&json!({}), &job, &leg, 0).is_err());
        leg.value["leg"]["setup"]["npmCi"] = json!(["services/netsapiens-mcp-mars"]);
        leg.value["leg"]["setup"]["install"] = json!(null);
        assert!(root_install(&json!({}), &job, &leg, 0).is_err());
        leg.value["leg"]["setup"]["install"] = json!("full");
        leg.value["leg"]["setup"]["npmCi"] = json!([]);
        leg.value["leg"]["installArgs"] = json!("");
        assert!(root_install(&json!({}), &job, &leg, 0).is_ok());
        let mut unknown = job.clone();
        unknown["steps"][0]["if"] = json!("${{ secrets.UNKNOWN }}");
        assert!(root_install(&json!({}), &unknown, &leg, 0).is_err());
    }

    #[test]
    fn pnpm_requires_the_observed_parent_to_pair_host_and_target() {
        let text = "importers:\n  .: {}\nsnapshots:\n  esbuild@1.2.3:\n    optionalDependencies:\n      '@esbuild/darwin-arm64': 1.2.3\n      '@esbuild/linux-x64': 1.2.3\n";
        let parse = |text: &str| {
            yaml_rust2::YamlLoader::load_from_str(text)
                .unwrap()
                .remove(0)
        };
        let path = Path::new("node_modules/.pnpm/esbuild@1.2.3/node_modules/esbuild/bin/esbuild");
        let check = |lock: &yaml_rust2::Yaml, path: &Path| {
            pnpm_relationship(
                lock,
                path,
                "esbuild",
                "@esbuild/darwin-arm64",
                "@esbuild/linux-x64",
                "1.2.3",
            )
        };
        assert!(check(&parse(text), path).is_ok());
        let other_version = format!("{text}  esbuild@1.2.4:\n    optionalDependencies:\n      '@esbuild/darwin-arm64': 1.2.4\n      '@esbuild/linux-x64': 1.2.4\n");
        assert!(check(&parse(&other_version), path).is_ok());
        let unrelated = text.replace("  esbuild@1.2.3:", "  another@1.2.3:");
        assert!(check(&parse(&unrelated), path).is_err());
        let wrong_version =
            text.replace("'@esbuild/linux-x64': 1.2.3", "'@esbuild/linux-x64': 1.2.4");
        assert!(check(&parse(&wrong_version), path).is_err());
        let direct = text.replace(
            "  .: {}",
            "  .:\n    dependencies:\n      '@esbuild/darwin-arm64': 1.2.3",
        );
        assert!(check(&parse(&direct), path).is_err());
        assert!(check(
            &parse(text),
            Path::new("node_modules/.pnpm/esbuild@9.0.0/node_modules/esbuild/bin/esbuild")
        )
        .is_err());
    }

    #[test]
    fn archive_authenticates_observed_bytes() {
        let (archive, integrity) = fixture();
        let observed = blake3::hash(b"native release bytes").to_hex().to_string();
        assert!(archive_has(&archive, &integrity, &observed).unwrap());
        assert!(!archive_has(
            &archive,
            &integrity,
            &blake3::hash(b"tampered").to_hex().to_string()
        )
        .unwrap());
        let mut altered = archive;
        altered[0] ^= 1;
        assert!(archive_has(&altered, &integrity, &observed).is_err());
        assert!(archive_has(&altered, "sha1-unsupported", &observed).is_err());
    }
}

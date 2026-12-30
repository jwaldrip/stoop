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
) -> Result<(), String> {
    use crate::gittree::{Entry, GitTree};

    let mut tree = GitTree::load(repo, "HEAD").map_err(|e| e.0)?;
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
        if host_version.is_some() {
            if host_version != Some(version) || optional[target].as_str() != Some(version) {
                return Err("native host and target are not paired under every parent".into());
            }
            found = true;
            if key.as_str() == Some(format!("{owner}@{version}").as_str()) {
                owner_found = true;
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

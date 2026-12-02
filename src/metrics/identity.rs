use ring::digest::SHA256;
use std::fmt::Write;

fn host(value: &str) -> Option<String> {
    let value = value.to_ascii_lowercase();
    if value.len() > 253
        || !value.contains('.')
        || !value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    {
        return None;
    }
    Some(value)
}

fn authority(value: &str) -> Option<String> {
    let host_port = value.rsplit('@').next()?;
    if host_port.contains(['[', ']']) {
        return None;
    }
    let name = match host_port.rsplit_once(':') {
        Some((name, port)) if port.parse::<u16>().ok().is_some_and(|value| value != 0) => name,
        Some(_) => return None,
        None => host_port,
    };
    host(name)
}

fn path(value: &str, remote: bool) -> Option<String> {
    let value = if remote {
        value.strip_suffix('/').unwrap_or(value)
    } else {
        value
    };
    let value = if remote {
        value.strip_suffix(".git").unwrap_or(value)
    } else {
        value
    };
    let mut parts = value.split('/');
    let owner = parts.next()?;
    let name = parts.next()?;
    if parts.next().is_some()
        || [owner, name].iter().any(|part| {
            part.is_empty()
                || *part == "."
                || *part == ".."
                || !part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        })
    {
        return None;
    }
    Some(value.to_ascii_lowercase())
}

fn split_url(value: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = value.split_once("://")?;
    if !["https", "http", "ssh", "git", "git+ssh", "ssh+git"]
        .iter()
        .any(|s| scheme.eq_ignore_ascii_case(s))
    {
        return None;
    }
    rest.split_once('/')
}

pub(crate) fn canonical_from_actions(server: &str, repository: &str) -> Option<String> {
    let (scheme, rest) = server.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let authority_text = rest.strip_suffix('/').unwrap_or(rest);
    if authority_text.contains('/') {
        return None;
    }
    Some(format!(
        "{}/{}",
        authority(authority_text)?,
        path(repository, false)?
    ))
}

#[allow(dead_code)]
pub(crate) fn canonical_from_remote(remote: &str) -> Option<String> {
    if let Some((host_part, path_part)) = split_url(remote) {
        return Some(format!(
            "{}/{}",
            authority(host_part)?,
            path(path_part, true)?
        ));
    }
    if remote.contains("://") {
        return None;
    }
    let (host_part, path_part) = remote.split_once(':')?;
    if host_part.contains('/') {
        return None;
    }
    let path_part = path_part.strip_prefix('/').unwrap_or(path_part);
    Some(format!(
        "{}/{}",
        host(host_part.rsplit('@').next()?)?,
        path(path_part, true)?
    ))
}

pub(crate) fn project(canonical: &str) -> String {
    let mut context = ring::digest::Context::new(&SHA256);
    context.update(b"stoop metrics project v1\n");
    context.update(canonical.as_bytes());
    let hash = context.finish();
    let mut output = String::with_capacity(64);
    for byte in hash.as_ref() {
        write!(&mut output, "{byte:02x}").expect("writing to a string cannot fail");
    }
    output
}

#[cfg(unix)]
pub(crate) fn actions_project() -> Option<String> {
    let server = std::env::var("GITHUB_SERVER_URL").ok()?;
    let repo = std::env::var("GITHUB_REPOSITORY").ok()?;
    canonical_from_actions(&server, &repo).map(|canonical| project(&canonical))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_vectors_match() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../collector/schema/identity-vectors.json"))
                .unwrap();
        for case in vectors["pairs"].as_array().unwrap() {
            let actual = canonical_from_actions(
                case["server"].as_str().unwrap_or(""),
                case["repository"].as_str().unwrap_or(""),
            );
            assert_eq!(actual.as_deref(), case["canonical"].as_str(), "{case}");
            assert_eq!(
                actual.as_deref().map(project),
                case["project"].as_str().map(str::to_owned)
            );
        }
        for case in vectors["remotes"].as_array().unwrap() {
            let actual = canonical_from_remote(case["remote"].as_str().unwrap());
            assert_eq!(actual.as_deref(), case["canonical"].as_str(), "{case}");
            assert_eq!(
                actual.as_deref().map(project),
                case["project"].as_str().map(str::to_owned)
            );
        }
    }
}

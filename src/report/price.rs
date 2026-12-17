//! Published runner prices, expressed in microdollars per minute.
//! https://docs.github.com/en/billing/reference/actions-runner-pricing
//! https://docs.github.com/en/actions/reference/runners/github-hosted-runners
//! https://namespace.so/pricing#shape-unit-minutes
use serde_json::Value;

pub(crate) const RATES: &str = "stoop-rates/1";

pub(crate) fn classify(
    labels: &[String],
    group: Option<&str>,
    observed: bool,
) -> Option<&'static str> {
    if observed != group.is_some() || group.is_some_and(str::is_empty) {
        return None;
    }
    let mut found = None;
    for label in labels {
        let lower = label.to_ascii_lowercase();
        let class = match lower.as_str() {
            "ubuntu-latest" | "ubuntu-26.04" | "ubuntu-24.04" | "ubuntu-22.04" => {
                Some("github-linux-x64")
            }
            "ubuntu-26.04-arm" | "ubuntu-24.04-arm" | "ubuntu-22.04-arm" => {
                Some("github-linux-arm64")
            }
            "ubuntu-slim" => Some("github-linux-slim"),
            "windows-latest" | "windows-2025" | "windows-2025-vs2026" | "windows-2022" => {
                Some("github-windows-x64")
            }
            "windows-11-arm" | "windows-11-vs2026-arm" => Some("github-windows-arm64"),
            "macos-latest" | "macos-26" | "macos-26-intel" | "macos-15" | "macos-15-intel"
            | "macos-14" | "xcode-27" => Some("github-macos"),
            "nscloud-ubuntu-24.04-amd64-2x4" | "nscloud-ubuntu-24.04-amd64-2x4-with-features" => {
                Some("namespace-linux-amd64-2x4")
            }
            "nscloud-ubuntu-24.04-amd64-4x8" | "nscloud-ubuntu-24.04-amd64-4x8-with-features" => {
                Some("namespace-linux-amd64-4x8")
            }
            _ if lower.starts_with("namespace-features:") => continue,
            _ => return None,
        };
        if found.is_some() {
            return None;
        }
        found = class;
    }
    let class = found?;
    if class.starts_with("github-") {
        if labels.len() != 1 || (observed && group != Some("GitHub Actions")) {
            return None;
        }
    } else if observed && group == Some("GitHub Actions") {
        return None;
    }
    Some(class)
}

pub(crate) fn info(class: &str, visibility: Option<&str>) -> Option<(&'static str, u64)> {
    let (name, rate) = match class {
        "github-linux-x64" => ("GitHub-hosted Linux x64", 6000),
        "github-linux-arm64" => ("GitHub-hosted Linux arm64", 5000),
        "github-linux-slim" => ("GitHub-hosted Linux slim", 2000),
        "github-windows-x64" => ("GitHub-hosted Windows x64", 10000),
        "github-windows-arm64" => ("GitHub-hosted Windows arm64", 10000),
        "github-macos" => ("GitHub-hosted macOS", 62000),
        "namespace-linux-amd64-2x4" => ("Namespace Linux amd64 2x4", 2000),
        "namespace-linux-amd64-4x8" => ("Namespace Linux amd64 4x8", 4000),
        _ => return None,
    };
    if class.starts_with("github-") {
        match visibility {
            Some("public") => Some((name, 0)),
            Some("private") => Some((name, rate)),
            _ => None,
        }
    } else {
        Some((name, rate))
    }
}

pub(crate) fn labels(value: Option<&Value>) -> Result<Option<Vec<String>>, String> {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let values = value.as_array().ok_or("invalid runner labels")?;
    if values.is_empty() || values.len() > 32 {
        return Err("invalid runner labels".into());
    }
    values
        .iter()
        .map(|v| {
            let s = v.as_str().ok_or("invalid runner label")?;
            if s.is_empty() || s.len() > 256 || !s.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
                return Err("invalid runner label".into());
            }
            Ok(s.to_owned())
        })
        .collect::<Result<Vec<_>, String>>()
        .map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn c(labels: &[&str], group: Option<&str>, observed: bool) -> Option<&'static str> {
        classify(
            &labels.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            group,
            observed,
        )
    }
    #[test]
    fn only_evidenced_classes_are_priced() {
        assert_eq!(
            c(&["ubuntu-latest"], Some("GitHub Actions"), true),
            Some("github-linux-x64")
        );
        for (label, rate) in [
            ("macos-15-intel", 62000),
            ("macos-26", 62000),
            ("windows-11-arm", 10000),
            ("windows-2025-vs2026", 10000),
            ("ubuntu-26.04-arm", 5000),
        ] {
            let class = c(&[label], Some("GitHub Actions"), true).unwrap();
            assert_eq!(info(class, Some("private")).unwrap().1, rate);
            assert_eq!(info(class, Some("public")).unwrap().1, 0);
        }
        assert_eq!(c(&["macos-15-large"], Some("GitHub Actions"), true), None);
        assert_eq!(c(&["ubuntu-latest"], Some("Default"), true), None);
        assert_eq!(
            c(&["ubuntu-latest", "gpu"], Some("GitHub Actions"), true),
            None
        );
        assert_eq!(c(&["ubuntu-latest"], None, true), None);
        assert_eq!(c(&["ubuntu-latest"], None, false), Some("github-linux-x64"));
        let ns = [
            "nscloud-ubuntu-24.04-amd64-4x8-with-features",
            "namespace-features:x",
        ];
        assert_eq!(
            c(&ns, Some("Default"), true),
            Some("namespace-linux-amd64-4x8")
        );
        assert_eq!(c(&ns, Some("GitHub Actions"), true), None);
        assert_eq!(
            c(&["nscloud-ubuntu-24.04-amd64-8x16"], Some("Default"), true),
            None
        );
        assert_eq!(info("github-linux-x64", Some("private")).unwrap().1, 6000);
        assert_eq!(info("github-linux-x64", Some("public")).unwrap().1, 0);
        assert!(info("github-linux-x64", None).is_none());
        assert_eq!(info("namespace-linux-amd64-4x8", None).unwrap().1, 4000);
    }
}

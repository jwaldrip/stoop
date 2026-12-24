//! Published runner prices, expressed in microdollars per minute.
//! https://docs.github.com/en/billing/reference/actions-runner-pricing
//! https://docs.github.com/en/actions/reference/runners/github-hosted-runners
//! https://namespace.so/pricing#shape-unit-minutes
use serde_json::Value;

pub(crate) const RATES: &str = "stoop-rates/2";

/// A runner label without Namespace's `;job.priority=<n>` suffix. Priority only
/// orders queued jobs; the machine is the same, so it stays out of job identity.
pub(crate) fn unprioritized(label: &str) -> &str {
    match label.split_once(";job.priority=") {
        Some((base, digits))
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) =>
        {
            base
        }
        _ => label,
    }
}

fn namespace_class(label: &str) -> Option<&'static str> {
    let shape = unprioritized(label)
        .strip_prefix("nscloud-ubuntu-24.04-amd64-")
        .or_else(|| unprioritized(label).strip_prefix("nscloud-ubuntu-26.04-amd64-"))?;
    match shape.strip_suffix("-with-features").unwrap_or(shape) {
        "2x4" => Some("namespace-linux-amd64-2x4"),
        "4x8" => Some("namespace-linux-amd64-4x8"),
        "8x16" => Some("namespace-linux-amd64-8x16"),
        _ => None,
    }
}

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
            _ if lower.starts_with("namespace-features:") => continue,
            _ => Some(namespace_class(&lower)?),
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

// The original offline reader rejects any other non-null runner_class.
pub(super) fn legacy_info(class: &str) -> Option<(&'static str, u64)> {
    Some(match class {
        "github-linux-x64" => ("GitHub-hosted Linux x64", 6000),
        "github-linux-arm64" => ("GitHub-hosted Linux arm64", 5000),
        "github-linux-slim" => ("GitHub-hosted Linux slim", 2000),
        "github-windows-x64" => ("GitHub-hosted Windows x64", 10000),
        "github-windows-arm64" => ("GitHub-hosted Windows arm64", 10000),
        "github-macos" => ("GitHub-hosted macOS", 62000),
        "namespace-linux-amd64-2x4" => ("Namespace Linux amd64 2x4", 2000),
        "namespace-linux-amd64-4x8" => ("Namespace Linux amd64 4x8", 4000),
        _ => return None,
    })
}

pub(crate) fn info(class: &str, visibility: Option<&str>) -> Option<(&'static str, u64)> {
    let (name, rate) = match class {
        "namespace-linux-amd64-8x16" => ("Namespace Linux amd64 8x16", 8000),
        _ => legacy_info(class)?,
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
            Some("namespace-linux-amd64-8x16")
        );
        assert_eq!(info("github-linux-x64", Some("private")).unwrap().1, 6000);
        assert_eq!(info("github-linux-x64", Some("public")).unwrap().1, 0);
        assert!(info("github-linux-x64", None).is_none());
        assert_eq!(info("namespace-linux-amd64-4x8", None).unwrap().1, 4000);
    }

    #[test]
    fn namespace_rates_only_accept_listed_shapes_and_scheduling_suffixes() {
        for release in ["24.04", "26.04"] {
            for (size, rate) in [("2x4", 2000), ("4x8", 4000), ("8x16", 8000)] {
                let class = format!("namespace-linux-amd64-{size}");
                for suffix in [
                    "",
                    "-with-features",
                    ";job.priority=0",
                    "-with-features;job.priority=123",
                ] {
                    let label = format!("nscloud-ubuntu-{release}-amd64-{size}{suffix}");
                    assert_eq!(c(&[&label], None, false), Some(class.as_str()));
                    assert_eq!(c(&[&label], Some("Default"), true), Some(class.as_str()));
                }
                for visibility in [None, Some("public"), Some("private")] {
                    assert_eq!(info(&class, visibility).unwrap().1, rate);
                }
            }
        }
        for tail in [
            "16x32",
            "8x16-extra",
            "8x16-with-features-with-features",
            "8x16;job.priority=",
            "8x16;job.priority=-1",
            "8x16;job.priority=+1",
            "8x16;job.priority=1.0",
            "8x16;job.priority=1;job.priority=2",
            "8x16;job.priority=1;other=2",
            "8x16;job.priority=1-with-features",
        ] {
            let label = format!("nscloud-ubuntu-26.04-amd64-{tail}");
            assert_eq!(c(&[&label], None, false), None, "{label}");
        }
        assert_eq!(c(&["ubuntu-latest;job.priority=1"], None, false), None);
        assert_eq!(c(&["nscloud-ubuntu-22.04-amd64-8x16"], None, false), None);
        assert_eq!(c(&["nscloud-ubuntu-26.04-arm64-8x16"], None, false), None);
    }
}

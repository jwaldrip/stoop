use std::path::Path;
use std::sync::LazyLock;

#[derive(serde::Deserialize)]
struct Contract<'a> {
    #[serde(borrow)]
    directory: &'a str,
}

pub(crate) fn directory() -> &'static str {
    static NAME: LazyLock<&str> = LazyLock::new(|| {
        serde_json::from_str::<Contract<'static>>(include_str!(
            "../../action/shared/metrics-exclusion.json"
        ))
        .expect("the bundled metrics exclusion contract is valid")
        .directory
    });
    *NAME
}

/// Only an actual top-level directory is local-only.
pub(crate) fn is_local_metrics_dir(relative: &Path, is_directory: bool) -> bool {
    is_directory && relative == Path::new(directory())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_exclusion_vectors() {
        let contract: serde_json::Value =
            serde_json::from_str(include_str!("../../action/shared/metrics-exclusion.json"))
                .unwrap();
        assert_eq!(contract["v"], 1);
        assert_eq!(contract["directory"], directory());
        let cases = contract["cases"].as_array().unwrap();
        assert!(cases.len() >= 7);
        for case in cases {
            let path = Path::new(case["path"].as_str().unwrap());
            let kind = case["kind"].as_str().unwrap();
            assert_eq!(
                is_local_metrics_dir(path, kind == "directory"),
                case["excluded"].as_bool().unwrap(),
                "{path:?} ({kind})"
            );
        }
    }
}

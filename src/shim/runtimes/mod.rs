//! Registry of runtime hooks. Real runtimes stay inert until their own gates pass.

#[cfg(debug_assertions)]
mod fake;

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::path::Path;

pub(crate) struct Runtime {
    pub id: &'static str,
    pub default_on: bool,
    pub windows: bool,
    pub reason: &'static str,
    pub assets: fn() -> Vec<Asset>,
    pub plan: fn(&PlanCtx<'_>) -> Result<Vec<EnvEdit>, Skip>,
    pub path_shims: &'static [PathShim],
}

pub(crate) struct Asset {
    pub path: String,
    pub bytes: Cow<'static, [u8]>,
    pub executable: bool,
}

// Runtime-specific plans consume these fields once their hooks pass their gates.
#[allow(dead_code)]
pub(crate) struct PlanCtx<'a> {
    pub install: &'a Path,
    pub events: &'a Path,
    pub token: &'a str,
    pub get: &'a dyn Fn(&OsStr) -> Option<OsString>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EnvEdit {
    Set(OsString, OsString),
    Unset(OsString),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Skip(pub &'static str);

pub(crate) struct PathShim {
    pub tool: &'static str,
    pub args: &'static [&'static str],
}

fn no_assets() -> Vec<Asset> {
    Vec::new()
}

fn unavailable(_: &PlanCtx<'_>) -> Result<Vec<EnvEdit>, Skip> {
    Err(Skip("runtime hook is not implemented"))
}

macro_rules! stub {
    ($id:literal, $windows:expr) => {
        Runtime {
            id: $id,
            default_on: false,
            windows: $windows,
            reason: concat!("read through the ", $id, " hook"),
            assets: no_assets,
            plan: unavailable,
            path_shims: &[],
        }
    };
}

static RUNTIMES: &[Runtime] = &[
    stub!("node", true),
    stub!("bun", true),
    stub!("deno", false),
    stub!("python", true),
    stub!("ruby", true),
    stub!("perl", true),
    stub!("php", true),
    stub!("jvm", false),
    stub!("jvm-env", true),
    stub!("dotnet", false),
    stub!("beam", false),
    stub!("lua", false),
    stub!("r", true),
    stub!("julia", false),
    stub!("native", false),
    #[cfg(debug_assertions)]
    fake::RUNTIME,
];

/// All registered runtimes, in stable install order.
pub(crate) fn all() -> &'static [Runtime] {
    RUNTIMES
}

pub(crate) fn by_id(id: &str) -> Option<&'static Runtime> {
    all().iter().find(|runtime| runtime.id == id)
}

/// Invalid controls fail as a whole. Valid but unavailable runtimes report `Skip`
/// from their plans so another requested runtime can still be used.
pub(crate) fn select(
    value: Option<&OsStr>,
    diagnostic: bool,
) -> Result<Vec<&'static Runtime>, String> {
    let value = match value {
        Some(value) => value
            .to_str()
            .ok_or_else(|| "invalid STOOP_SHIMS value".to_owned())?,
        None => "default",
    };
    let mut selected = Vec::new();
    if matches!(value, "0" | "off" | "false" | "no") {
        return Ok(selected);
    }
    let value = if matches!(value, "1" | "on") {
        "default"
    } else {
        value
    };
    for id in value.split(',').map(str::trim) {
        if id == "default" {
            for runtime in all().iter().filter(|runtime| runtime.default_on) {
                if !selected
                    .iter()
                    .any(|other: &&Runtime| other.id == runtime.id)
                {
                    selected.push(runtime);
                }
            }
        } else {
            let runtime = by_id(id).ok_or_else(|| "invalid STOOP_SHIMS value".to_owned())?;
            if !selected.iter().any(|other| other.id == runtime.id) {
                selected.push(runtime);
            }
        }
    }

    if cfg!(windows) {
        if !diagnostic {
            return Ok(Vec::new());
        }
        selected.retain(|runtime| {
            if !runtime.windows {
                eprintln!(
                    "stoop: runtime hook {} is not available on Windows",
                    runtime.id
                );
            }
            runtime.windows
        });
    }
    Ok(selected)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(value: Option<&str>) -> Vec<&'static str> {
        select(value.map(OsStr::new), true)
            .unwrap()
            .into_iter()
            .map(|runtime| runtime.id)
            .collect()
    }

    #[test]
    fn default_and_disabled_selections_are_empty() {
        for value in [
            None,
            Some("1"),
            Some("on"),
            Some("default"),
            Some("0"),
            Some("off"),
            Some("false"),
            Some("no"),
        ] {
            assert!(ids(value).is_empty(), "{value:?}");
        }
    }

    #[test]
    fn registry_has_every_stub_with_no_default_runtime() {
        for id in [
            "node", "bun", "deno", "python", "ruby", "perl", "php", "jvm", "jvm-env", "dotnet",
            "beam", "lua", "r", "julia", "native",
        ] {
            let runtime = by_id(id).expect("registered runtime");
            assert!(!runtime.default_on);
            assert!((runtime.assets)().is_empty());
            assert!(runtime.path_shims.is_empty());
            let ctx = PlanCtx {
                install: Path::new("."),
                events: Path::new("."),
                token: "run",
                get: &|_| None,
            };
            assert!(matches!((runtime.plan)(&ctx), Err(Skip(_))));
        }
        assert!(by_id("not-a-runtime").is_none());
    }

    #[test]
    fn explicit_stubs_do_not_claim_to_be_installed() {
        for id in ["node", "python", "ruby"] {
            let selected = select(Some(OsStr::new(id)), true).unwrap();
            assert_eq!(selected.len(), 1);
            let ctx = PlanCtx {
                install: Path::new("."),
                events: Path::new("."),
                token: "run",
                get: &|_| None,
            };
            assert!(matches!((selected[0].plan)(&ctx), Err(Skip(_))));
        }
    }

    #[cfg(debug_assertions)]
    #[test]
    fn fake_is_explicit_and_duplicate_ids_are_deduplicated() {
        assert_eq!(ids(Some("fake,default,fake")), ["fake"]);
        let fake = by_id("fake").unwrap();
        assert!(!fake.default_on);
        assert!(fake.windows);
        assert!(fake.path_shims.is_empty());
        let ctx = PlanCtx {
            install: Path::new("."),
            events: Path::new("."),
            token: "run",
            get: &|_| None,
        };
        assert!((fake.plan)(&ctx).unwrap().is_empty());
        let assets = (fake.assets)();
        assert_eq!(
            assets
                .iter()
                .map(|asset| asset.path.as_str())
                .collect::<Vec<_>>(),
            ["fake/emit.sh"]
        );
        assert!(assets[0].executable);
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn fake_is_not_a_release_runtime() {
        assert!(by_id("fake").is_none());
        assert!(select(Some(OsStr::new("fake")), true).is_err());
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn release_registry_has_no_selectable_path_shims() {
        // PATH injection remains disabled until the launcher meets execvp semantics.
        for runtime in all() {
            assert!(
                runtime.path_shims.is_empty(),
                "{} exposes PATH shims in a release build",
                runtime.id
            );
            for diagnostic in [false, true] {
                let selected = select(Some(OsStr::new(runtime.id)), diagnostic).unwrap();
                assert!(selected.iter().all(|runtime| runtime.path_shims.is_empty()));
            }
        }
        for value in [None, Some("default"), Some("1"), Some("on")] {
            let selected = select(value.map(OsStr::new), true).unwrap();
            assert!(selected.iter().all(|runtime| runtime.path_shims.is_empty()));
        }
    }

    #[test]
    fn invalid_controls_never_select_a_partial_list() {
        for value in [
            "",
            "node,",
            ",node",
            "node,,python",
            "node,unknown",
            "default,off",
            "ON",
        ] {
            assert!(select(Some(OsStr::new(value)), true).is_err(), "{value:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn non_unicode_control_is_invalid() {
        use std::os::unix::ffi::OsStrExt;
        assert!(select(Some(OsStr::from_bytes(b"fake,\xff")), true).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_only_selects_supported_runtimes_for_diagnostics() {
        assert!(select(Some(OsStr::new("node")), false).unwrap().is_empty());
        assert!(select(Some(OsStr::new("native")), true).unwrap().is_empty());
    }
}

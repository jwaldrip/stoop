//! Node.js preload assets and environment injection.

use super::{Asset, EnvEdit, PlanCtx, Runtime, Skip};
use crate::shim::env::{prepend_words, Quoting};
use std::borrow::Cow;

fn assets() -> Vec<Asset> {
    vec![
        Asset {
            path: "node/hook.cjs".into(),
            bytes: Cow::Borrowed(include_bytes!("../../../shims/node/hook.cjs")),
            executable: false,
        },
        Asset {
            path: "node/package.json".into(),
            bytes: Cow::Borrowed(include_bytes!("../../../shims/node/package.json")),
            executable: false,
        },
    ]
}

fn plan(ctx: &PlanCtx<'_>) -> Result<Vec<EnvEdit>, Skip> {
    let path = ctx.install.join("node/hook.cjs");
    // NODE_OPTIONS accepts forward slashes on Windows; backslashes are rejected
    // by the shared quoting helper rather than passed through ambiguously.
    #[cfg(windows)]
    let path = {
        let value = path.to_string_lossy();
        let value = if let Some(rest) = value.strip_prefix(r"\\?\UNC\") {
            format!("//{}", rest.replace('\\', "/"))
        } else if let Some(rest) = value.strip_prefix(r"\\?\") {
            rest.replace('\\', "/")
        } else {
            value.replace('\\', "/")
        };
        std::path::PathBuf::from(value)
    };
    Ok(vec![prepend_words(
        ctx,
        "NODE_OPTIONS",
        "--require ",
        path.as_os_str(),
        "",
        Quoting::NodeOptions,
    )?])
}

pub(super) const RUNTIME: Runtime = Runtime {
    id: "node",
    default_on: false,
    windows: true,
    reason: "read through the node hook",
    assets,
    plan,
    path_shims: &[],
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::{OsStr, OsString};
    use std::path::Path;

    #[test]
    fn node_options_precedes_the_users_options_and_quotes_spaces() {
        let get =
            |name: &OsStr| (name == "NODE_OPTIONS").then(|| OsString::from("--require user.cjs"));
        let ctx = PlanCtx {
            install: Path::new("/tmp/shim home"),
            events: Path::new("/tmp/events"),
            token: "token",
            get: &get,
        };
        let edits = plan(&ctx).unwrap();
        assert_eq!(
            edits,
            [EnvEdit::Set(
                "NODE_OPTIONS".into(),
                "--require \"/tmp/shim home/node/hook.cjs\" --require user.cjs".into(),
            )]
        );
    }

    #[test]
    fn ambiguous_node_options_paths_are_rejected() {
        for install in ["/tmp/quote\"", "/tmp/line\nbreak"] {
            let ctx = PlanCtx {
                install: Path::new(install),
                events: Path::new("/tmp/events"),
                token: "token",
                get: &|_| None,
            };
            assert!(matches!(plan(&ctx), Err(Skip(_))));
        }
    }

    #[cfg(windows)]
    #[test]
    fn node_options_removes_verbatim_windows_prefix() {
        let ctx = PlanCtx {
            install: Path::new(r"\\?\C:\shim home"),
            events: Path::new(r"C:\events"),
            token: "token",
            get: &|_| None,
        };
        assert_eq!(
            plan(&ctx).unwrap(),
            [EnvEdit::Set(
                "NODE_OPTIONS".into(),
                "--require \"C:/shim home/node/hook.cjs\"".into(),
            )]
        );
    }
}

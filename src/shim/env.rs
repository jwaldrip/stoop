//! Helpers used by runtime plans to chain the child's existing environment.
// No real runtime is enabled until its separate transparency gates pass.
#![allow(dead_code)]

use super::runtimes::{EnvEdit, PlanCtx, Skip};
use std::ffi::{OsStr, OsString};
use std::path::Path;

#[cfg(windows)]
const PATH_SEPARATOR: &str = ";";
#[cfg(not(windows))]
const PATH_SEPARATOR: &str = ":";

fn private_control_name(name: &OsStr, case_insensitive: bool) -> bool {
    let bytes = name.as_encoded_bytes();
    let matches = |candidate: &[u8]| {
        if case_insensitive {
            bytes.eq_ignore_ascii_case(candidate)
        } else {
            bytes == candidate
        }
    };
    let prefix = b"STOOP_SHIM_ORIG_";
    matches(b"STOOP_SHIM_EVENTS")
        || matches(b"STOOP_SHIM_RUN")
        || matches(b"STOOP_SHIM_CHAIN")
        || bytes.get(..prefix.len()).is_some_and(|start| {
            if case_insensitive {
                start.eq_ignore_ascii_case(prefix)
            } else {
                start == prefix
            }
        })
}

/// Remove only child-private controls; user-facing STOOP_SHIM settings remain.
pub(crate) fn private_control_edits() -> Vec<EnvEdit> {
    std::env::vars_os()
        .filter_map(|(name, _)| {
            private_control_name(&name, cfg!(windows)).then_some(EnvEdit::Unset(name))
        })
        .collect()
}

#[derive(Clone, Copy)]
pub(crate) enum Quoting {
    NodeOptions,
    Plain,
}

/// Reject a path that would split into multiple list entries.
fn path_entry(path: &Path) -> Result<&OsStr, Skip> {
    let value = path.as_os_str();
    if value
        .as_encoded_bytes()
        .contains(&PATH_SEPARATOR.as_bytes()[0])
    {
        Err(Skip("hook path contains the path separator"))
    } else {
        Ok(value)
    }
}

/// Preserve an existing empty entry, which can have special runtime meaning.
pub(crate) fn prepend_path_list(
    ctx: &PlanCtx<'_>,
    name: &str,
    path: &Path,
) -> Result<EnvEdit, Skip> {
    let mut value = path_entry(path)?.to_os_string();
    if let Some(original) = (ctx.get)(OsStr::new(name)) {
        value.push(PATH_SEPARATOR);
        value.push(original);
    }
    Ok(EnvEdit::Set(name.into(), value))
}

/// `default_if_unset` retains a leading empty entry for PHP's compiled-in ini path.
pub(crate) fn append_path_list(
    ctx: &PlanCtx<'_>,
    name: &str,
    path: &Path,
    default_if_unset: bool,
) -> Result<EnvEdit, Skip> {
    let path = path_entry(path)?;
    let original = (ctx.get)(OsStr::new(name));
    let mut value = OsString::new();
    if let Some(original) = original {
        value.push(original);
        value.push(PATH_SEPARATOR);
    } else if default_if_unset {
        value.push(PATH_SEPARATOR);
    }
    value.push(path);
    Ok(EnvEdit::Set(name.into(), value))
}

/// Validate the unquoted path part of an option before placing it in a word list.
pub(crate) fn no_whitespace(value: &OsStr) -> Result<(), Skip> {
    let whitespace = match value.to_str() {
        Some(value) => value.chars().any(char::is_whitespace),
        None => value.as_encoded_bytes().iter().any(u8::is_ascii_whitespace),
    };
    if whitespace {
        Err(Skip("hook path contains whitespace"))
    } else {
        Ok(())
    }
}

/// Prepend an option comprising a literal prefix, one quoted or plain path, and a suffix.
/// The caller validates any option-specific constraints beyond whitespace.
pub(crate) fn prepend_words(
    ctx: &PlanCtx<'_>,
    name: &str,
    prefix: &str,
    word: &OsStr,
    suffix: &str,
    quoting: Quoting,
) -> Result<EnvEdit, Skip> {
    let mut value = OsString::from(prefix);
    match quoting {
        Quoting::NodeOptions => {
            if word
                .as_encoded_bytes()
                .iter()
                .any(|&b| matches!(b, b'"' | b'\\' | b'\n' | b'\r'))
            {
                return Err(Skip("hook path cannot be quoted in NODE_OPTIONS"));
            }
            value.push("\"");
            value.push(word);
            value.push("\"");
        }
        Quoting::Plain => {
            no_whitespace(word)?;
            value.push(word);
        }
    }
    value.push(suffix);
    if let Some(original) = (ctx.get)(OsStr::new(name)) {
        if !original.is_empty() {
            value.push(" ");
            value.push(original);
        }
    }
    Ok(EnvEdit::Set(name.into(), value))
}

/// Replace any inherited shim-original value even if the user's variable was unset.
pub(crate) fn save_original(ctx: &PlanCtx<'_>, name: &str) -> EnvEdit {
    let mut saved = OsString::from("STOOP_SHIM_ORIG_");
    saved.push(name);
    match (ctx.get)(OsStr::new(name)) {
        Some(value) => EnvEdit::Set(saved, value),
        None => EnvEdit::Unset(saved),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn ctx<'a>(get: &'a dyn Fn(&OsStr) -> Option<OsString>) -> PlanCtx<'a> {
        PlanCtx {
            install: Path::new("."),
            events: Path::new("."),
            token: "run",
            get,
        }
    }

    #[test]
    fn path_lists_preserve_order_empty_entries_and_unset_php_default() {
        let get = |name: &OsStr| match name.to_str() {
            Some("SET") => Some(OsString::from("user")),
            Some("EMPTY") => Some(OsString::new()),
            _ => None,
        };
        let ctx = ctx(&get);
        let sep = PATH_SEPARATOR;
        assert_eq!(
            prepend_path_list(&ctx, "SET", Path::new("hook")).unwrap(),
            EnvEdit::Set("SET".into(), format!("hook{sep}user").into())
        );
        assert_eq!(
            prepend_path_list(&ctx, "EMPTY", Path::new("hook")).unwrap(),
            EnvEdit::Set("EMPTY".into(), format!("hook{sep}").into())
        );
        assert_eq!(
            prepend_path_list(&ctx, "UNSET", Path::new("hook")).unwrap(),
            EnvEdit::Set("UNSET".into(), "hook".into())
        );
        assert_eq!(
            append_path_list(&ctx, "SET", Path::new("hook"), false).unwrap(),
            EnvEdit::Set("SET".into(), format!("user{sep}hook").into())
        );
        assert_eq!(
            append_path_list(&ctx, "EMPTY", Path::new("hook"), false).unwrap(),
            EnvEdit::Set("EMPTY".into(), format!("{sep}hook").into())
        );
        assert_eq!(
            append_path_list(&ctx, "UNSET", Path::new("hook"), true).unwrap(),
            EnvEdit::Set("UNSET".into(), format!("{sep}hook").into())
        );
        assert!(prepend_path_list(&ctx, "SET", Path::new(&format!("hook{sep}bad"))).is_err());
        assert!(append_path_list(&ctx, "SET", Path::new(&format!("hook{sep}bad")), false).is_err());
    }

    #[test]
    fn word_options_quote_node_paths_and_chain_original_flags() {
        let values = BTreeMap::from([(
            OsString::from("NODE_OPTIONS"),
            OsString::from("--trace-warnings"),
        )]);
        let get = |name: &OsStr| values.get(name).cloned();
        let ctx = ctx(&get);
        assert_eq!(
            prepend_words(
                &ctx,
                "NODE_OPTIONS",
                "--require ",
                OsStr::new("path with space/hook.cjs"),
                "",
                Quoting::NodeOptions
            )
            .unwrap(),
            EnvEdit::Set(
                "NODE_OPTIONS".into(),
                "--require \"path with space/hook.cjs\" --trace-warnings".into()
            )
        );
        for bad in ["bad\"path", "bad\\path", "bad\npath", "bad\rpath"] {
            assert!(prepend_words(
                &ctx,
                "NODE_OPTIONS",
                "--require ",
                OsStr::new(bad),
                "",
                Quoting::NodeOptions
            )
            .is_err());
        }
        assert!(prepend_words(
            &ctx,
            "BUN_OPTIONS",
            "--preload=",
            OsStr::new("path with space"),
            "",
            Quoting::Plain
        )
        .is_err());
        assert!(no_whitespace(OsStr::new("path\u{a0}part")).is_err());
        assert_eq!(
            prepend_words(
                &ctx,
                "BUN_OPTIONS",
                "--preload=",
                OsStr::new("hook.cjs"),
                "",
                Quoting::Plain
            )
            .unwrap(),
            EnvEdit::Set("BUN_OPTIONS".into(), "--preload=hook.cjs".into())
        );
    }

    #[test]
    fn original_preserves_empty_value_and_unsets_spoofed_save() {
        let get = |name: &OsStr| (name == OsStr::new("R_PROFILE")).then(OsString::new);
        let ctx = ctx(&get);
        assert_eq!(
            save_original(&ctx, "R_PROFILE"),
            EnvEdit::Set("STOOP_SHIM_ORIG_R_PROFILE".into(), "".into())
        );
        assert_eq!(
            save_original(&ctx, "LUA_INIT"),
            EnvEdit::Unset("STOOP_SHIM_ORIG_LUA_INIT".into())
        );
    }

    #[test]
    fn windows_private_control_names_ignore_ascii_case() {
        for name in [
            "stoop_shim_chain",
            "Stoop_Shim_Events",
            "stoop_shim_run",
            "stoop_shim_orig_R_PROFILE",
        ] {
            assert!(private_control_name(OsStr::new(name), true), "{name}");
            assert!(!private_control_name(OsStr::new(name), false), "{name}");
        }
        assert!(!private_control_name(OsStr::new("STOOP_SHIM_HOME"), true));
    }
    #[cfg(unix)]
    #[test]
    fn plain_launch_removes_inherited_private_controls() {
        use std::process::Command;
        if let Some(output) = std::env::var_os("STOOP_TEST_PRIVATE_CONTROL_OUTPUT") {
            let script = r#"printf '%s|%s|%s|%s|%s' "${STOOP_SHIM_EVENTS-unset}" "${STOOP_SHIM_RUN-unset}" "${STOOP_SHIM_CHAIN-unset}" "${STOOP_SHIM_ORIG_R_PROFILE-unset}" "$STOOP_SHIM_HOME" > "$1""#;
            let args = [
                "/bin/sh".into(),
                "-c".into(),
                script.into(),
                "test".into(),
                output,
            ];
            assert_eq!(crate::run::plain(&args, &[]), 0);
            return;
        }
        let path =
            std::env::temp_dir().join(format!("stoop-private-controls-{}", std::process::id()));
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "shim::env::tests::plain_launch_removes_inherited_private_controls",
            ])
            .env("STOOP_TEST_PRIVATE_CONTROL_OUTPUT", &path)
            .env("STOOP_SHIM_EVENTS", "hostile-events")
            .env("STOOP_SHIM_RUN", "hostile-run")
            .env("STOOP_SHIM_CHAIN", "hostile-chain")
            .env("STOOP_SHIM_ORIG_R_PROFILE", "hostile-original")
            .env("STOOP_SHIM_HOME", "user-home")
            .status()
            .unwrap();
        let output = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        assert!(status.success());
        assert_eq!(output, "unset|unset|unset|unset|user-home");
    }
}

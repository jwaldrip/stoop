//! Environment spellings of the run options.
//!
//! A CI job can set a variable once for every step, which a flag cannot do. Each variable here
//! spells one option of `stoop run`, `stoop explain` and `stoop sh`:
//!
//! * a scalar option (`STOOP_KEY`, `STOOP_ROOT`, `STOOP_MAX_AGE`) is the default for its flag, so
//!   the flag wins when both are given;
//! * a repeatable option (`STOOP_ENV`, `STOOP_IGNORE_ENV`, `STOOP_ENV_MENTION_IGNORE`,
//!   `STOOP_IGNORE`, `STOOP_PROBE`) takes one
//!   value per line and adds to the flags, flags first, as `STOOP_RESTORE` does;
//! * a switch (`STOOP_ALLOW_ID_TOKEN`, `STOOP_QUIET`, `STOOP_LITERAL`, `STOOP_ENABLE_CI_ENV`) is on unless empty, `0`,
//!   `false`, `no` or `off`, and a flag turns it on regardless.
//!
//! The values land in [`Opts`] before anything reads it, so a probe or an ignore rule given by
//! variable is part of the proof exactly as the same flag would be. The variables themselves are
//! never inputs of the wrapped command: [`option_variable`] keeps them out of the environment
//! relevance rules unless the command names one.

use crate::run::{self, Opts};
use std::ffi::OsString;
use std::path::PathBuf;

/// Each variable and the option it spells.
pub(crate) const VARIABLES: &[(&str, &str)] = &[
    ("STOOP_KEY", "--key"),
    ("STOOP_ROOT", "--root"),
    ("STOOP_ENV", "--env"),
    ("STOOP_IDENTITY_ENV", "--identity-env"),
    ("STOOP_IGNORE_ENV", "--ignore-env"),
    ("STOOP_ENV_MENTION_IGNORE", "--env-mention-ignore"),
    ("STOOP_IGNORE", "--ignore"),
    ("STOOP_PROBE", "--probe"),
    ("STOOP_MAX_AGE", "--max-age"),
    ("STOOP_ALLOW_ID_TOKEN", "--allow-id-token"),
    ("STOOP_QUIET", "--quiet"),
    ("STOOP_LITERAL", "--literal"),
    ("STOOP_NO_OUTPUTS", "--no-outputs"),
    ("STOOP_ENABLE_CI_ENV", "--enable-ci-env"),
];

/// Whether `name` is one of these option variables.
pub(crate) fn option_variable(name: &str) -> bool {
    VARIABLES.iter().any(|(variable, _)| *variable == name)
}

/// Whether the command takes these variables: the three a CI step runs.
pub(crate) fn applies_to(command: &str) -> bool {
    matches!(command, "run" | "explain" | "sh")
}

/// Fold the process environment into `o`, which already holds the parsed flags.
pub(crate) fn apply(o: &mut Opts) -> Result<(), String> {
    apply_from(o, &|name| std::env::var_os(name))
}

fn apply_from(o: &mut Opts, get: &dyn Fn(&str) -> Option<OsString>) -> Result<(), String> {
    if o.key.is_none() {
        o.key = text(get, "STOOP_KEY")?;
    }
    if o.root.is_none() {
        o.root = text(get, "STOOP_ROOT")?.map(PathBuf::from);
    }
    if o.max_age.is_none() {
        if let Some(value) = text(get, "STOOP_MAX_AGE")? {
            o.max_age =
                Some(run::parse_age(&value).map_err(|error| format!("STOOP_MAX_AGE: {error}"))?);
        }
    }
    o.env.extend(lines(get, "STOOP_ENV")?);
    o.ignore_env.extend(lines(get, "STOOP_IGNORE_ENV")?);
    o.env_mention_ignore
        .extend(lines(get, "STOOP_ENV_MENTION_IGNORE")?);
    o.ignore.extend(lines(get, "STOOP_IGNORE")?);
    o.probes.extend(lines(get, "STOOP_PROBE")?);
    o.allow_id_token |= switch(get, "STOOP_ALLOW_ID_TOKEN");
    o.quiet |= switch(get, "STOOP_QUIET");
    o.literal |= switch(get, "STOOP_LITERAL");
    o.no_outputs |= switch(get, "STOOP_NO_OUTPUTS");
    o.enable_ci_env |= switch(get, "STOOP_ENABLE_CI_ENV");
    Ok(())
}

/// A value variable. Empty or blank counts as unset, and a value that is not UTF-8 is refused.
fn text(get: &dyn Fn(&str) -> Option<OsString>, name: &str) -> Result<Option<String>, String> {
    let Some(raw) = get(name) else {
        return Ok(None);
    };
    let value = raw
        .into_string()
        .map_err(|_| format!("{name} is not valid UTF-8"))?;
    Ok((!value.trim().is_empty()).then_some(value))
}

/// A list variable: one value per line, empty lines skipped, a trailing carriage return dropped.
fn lines(get: &dyn Fn(&str) -> Option<OsString>, name: &str) -> Result<Vec<String>, String> {
    let Some(raw) = get(name) else {
        return Ok(Vec::new());
    };
    let value = raw
        .into_string()
        .map_err(|_| format!("{name} is not valid UTF-8"))?;
    Ok(value
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect())
}

/// A switch variable. A value that is not UTF-8 is not one stoop recognises, so it is off: every
/// switch here widens what a step may do or hides output, and none should turn on by accident.
fn switch(get: &dyn Fn(&str) -> Option<OsString>, name: &str) -> bool {
    get(name)
        .and_then(|raw| raw.into_string().ok())
        .is_some_and(|value| run::switch_text(&value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn with(pairs: &[(&str, &str)], flags: impl FnOnce(&mut Opts)) -> Result<Opts, String> {
        let map: HashMap<String, OsString> = pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), OsString::from(value)))
            .collect();
        let mut o = Opts::default();
        flags(&mut o);
        apply_from(&mut o, &|name| map.get(name).cloned())?;
        Ok(o)
    }

    fn env_only(pairs: &[(&str, &str)]) -> Result<Opts, String> {
        with(pairs, |_| {})
    }

    #[test]
    fn nothing_set_changes_nothing() {
        let o = env_only(&[]).unwrap();
        assert!(o.key.is_none() && o.root.is_none() && o.max_age.is_none());
        assert!(o.env.is_empty() && o.ignore_env.is_empty() && o.ignore.is_empty());
        assert!(o.probes.is_empty());
        assert!(!o.allow_id_token && !o.quiet && !o.literal && !o.enable_ci_env);
    }

    #[test]
    fn scalars_fill_in_what_the_flags_left_unset() {
        let o = env_only(&[
            ("STOOP_KEY", "named"),
            ("STOOP_ROOT", "sub/dir"),
            ("STOOP_MAX_AGE", "2h"),
        ])
        .unwrap();
        assert_eq!(o.key.as_deref(), Some("named"));
        assert_eq!(o.root, Some(PathBuf::from("sub/dir")));
        assert_eq!(o.max_age, Some(7200));
    }

    #[test]
    fn a_flag_wins_over_the_variable_for_a_scalar() {
        let o = with(
            &[
                ("STOOP_KEY", "from-env"),
                ("STOOP_ROOT", "env-root"),
                ("STOOP_MAX_AGE", "2h"),
            ],
            |o| {
                o.key = Some("from-flag".into());
                o.root = Some(PathBuf::from("flag-root"));
                o.max_age = Some(0);
            },
        )
        .unwrap();
        assert_eq!(o.key.as_deref(), Some("from-flag"));
        assert_eq!(o.root, Some(PathBuf::from("flag-root")));
        assert_eq!(
            o.max_age,
            Some(0),
            "a flag of 0 (never expire) is still a flag"
        );
    }

    #[test]
    fn empty_and_blank_scalars_are_unset() {
        let o = env_only(&[
            ("STOOP_KEY", ""),
            ("STOOP_ROOT", "  "),
            ("STOOP_MAX_AGE", "\t"),
        ])
        .unwrap();
        assert!(o.key.is_none() && o.root.is_none() && o.max_age.is_none());
    }

    #[test]
    fn lists_take_one_value_per_line_and_follow_the_flags() {
        let o = with(
            &[
                ("STOOP_PROBE", "git rev-parse HEAD\n\ncat version\r\n"),
                ("STOOP_IGNORE", "target/\n*.log"),
                ("STOOP_ENV", "FOO\nBAR"),
                ("STOOP_IGNORE_ENV", "HOSTNAME"),
                ("STOOP_ENV_MENTION_IGNORE", ".github/workflows/**\ndocs"),
            ],
            |o| {
                o.probes.push("from-flag".into());
                o.ignore.push("flag/".into());
                o.env.push("BAZ".into());
                o.ignore_env.push("SHLVL".into());
                o.env_mention_ignore.push("fixtures/**".into());
            },
        )
        .unwrap();
        assert_eq!(o.probes, ["from-flag", "git rev-parse HEAD", "cat version"]);
        assert_eq!(o.ignore, ["flag/", "target/", "*.log"]);
        assert_eq!(o.env, ["BAZ", "FOO", "BAR"]);
        assert_eq!(o.ignore_env, ["SHLVL", "HOSTNAME"]);
        assert_eq!(
            o.env_mention_ignore,
            ["fixtures/**", ".github/workflows/**", "docs"]
        );
    }

    #[test]
    fn an_empty_list_variable_adds_nothing() {
        let o = env_only(&[("STOOP_PROBE", ""), ("STOOP_IGNORE", "\n\n")]).unwrap();
        assert!(o.probes.is_empty() && o.ignore.is_empty());
    }

    #[test]
    fn switches_follow_the_shared_truthiness() {
        for on in ["1", "true", "yes", "on", "anything"] {
            let o = env_only(&[
                ("STOOP_ALLOW_ID_TOKEN", on),
                ("STOOP_QUIET", on),
                ("STOOP_LITERAL", on),
                ("STOOP_ENABLE_CI_ENV", on),
            ])
            .unwrap();
            assert!(
                o.allow_id_token && o.quiet && o.literal && o.enable_ci_env,
                "{on}"
            );
        }
        for off in ["", "0", "false", "no", "off", " OFF ", "False"] {
            let o = env_only(&[
                ("STOOP_ALLOW_ID_TOKEN", off),
                ("STOOP_QUIET", off),
                ("STOOP_LITERAL", off),
                ("STOOP_ENABLE_CI_ENV", off),
            ])
            .unwrap();
            assert!(
                !o.allow_id_token && !o.quiet && !o.literal && !o.enable_ci_env,
                "{off:?}"
            );
        }
    }

    #[test]
    fn a_flag_turns_a_switch_on_even_when_the_variable_is_off() {
        let o = with(&[("STOOP_QUIET", "0"), ("STOOP_ENABLE_CI_ENV", "0")], |o| {
            o.quiet = true;
            o.enable_ci_env = true;
        })
        .unwrap();
        assert!(o.quiet && o.enable_ci_env);
    }

    #[test]
    fn a_bad_duration_is_refused_and_names_the_variable() {
        for bad in ["soon", "5x", "-3"] {
            let error = env_only(&[("STOOP_MAX_AGE", bad)]).err().expect("refused");
            assert!(error.starts_with("STOOP_MAX_AGE: "), "{bad}: {error}");
        }
    }

    #[test]
    fn a_flag_replaces_a_scalar_variable_without_parsing_it() {
        // The flag stands in for the variable entirely, so a bad value behind it is never read.
        let o = with(&[("STOOP_MAX_AGE", "soon")], |o| o.max_age = Some(5)).unwrap();
        assert_eq!(o.max_age, Some(5));
    }

    #[cfg(unix)]
    #[test]
    fn a_value_that_is_not_utf8_is_refused_or_off() {
        use std::os::unix::ffi::OsStringExt;
        let bad = OsString::from_vec(vec![b'x', 0xff]);
        for name in [
            "STOOP_KEY",
            "STOOP_ROOT",
            "STOOP_MAX_AGE",
            "STOOP_PROBE",
            "STOOP_IGNORE",
            "STOOP_ENV",
            "STOOP_IGNORE_ENV",
            "STOOP_ENV_MENTION_IGNORE",
        ] {
            let mut o = Opts::default();
            let error =
                apply_from(&mut o, &|asked| (asked == name).then(|| bad.clone())).unwrap_err();
            assert_eq!(error, format!("{name} is not valid UTF-8"));
        }
        for name in [
            "STOOP_ALLOW_ID_TOKEN",
            "STOOP_QUIET",
            "STOOP_LITERAL",
            "STOOP_NO_OUTPUTS",
        ] {
            let mut o = Opts::default();
            apply_from(&mut o, &|asked| (asked == name).then(|| bad.clone())).unwrap();
            assert!(
                !o.allow_id_token && !o.quiet && !o.literal && !o.no_outputs,
                "{name}"
            );
        }
    }

    #[test]
    fn the_variable_table_matches_the_documented_options() {
        let names: Vec<&str> = VARIABLES.iter().map(|(name, _)| *name).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), names.len(), "a variable is listed twice");
        for (name, flag) in VARIABLES {
            assert!(name.starts_with("STOOP_") && flag.starts_with("--"));
            assert!(option_variable(name));
        }
        assert!(!option_variable("STOOP_FULL") && !option_variable("STOOP_STORE"));
    }

    #[test]
    fn only_the_ci_step_commands_take_the_variables() {
        for command in ["run", "explain", "sh"] {
            assert!(applies_to(command));
        }
        for command in ["ls", "forget", "prune", "plan", "mcp", "summary", "store"] {
            assert!(!applies_to(command));
        }
    }
}

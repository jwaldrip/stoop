use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Place {
    GitHubActions,
    OtherCi(&'static str),
    Elevated(&'static str),
    Developer,
}

const NAMES: &[&str] = &[
    "ACT",
    "GITHUB_ACTIONS",
    "RUNNER_TEMP",
    "CI",
    "JENKINS_URL",
    "JENKINS_HOME",
    "TEAMCITY_VERSION",
    "TF_BUILD",
    "CODEBUILD_BUILD_ID",
    "SUDO_UID",
    "SUDO_USER",
    "DOAS_USER",
    "PKEXEC_UID",
    "HOME",
];

type Environment = BTreeMap<&'static str, OsString>;

fn classify(env: &Environment, home_owned: impl FnOnce(&Path) -> bool) -> Place {
    if env.contains_key("ACT") {
        return Place::OtherCi("ACT");
    }
    if let Some(value) = env.get("GITHUB_ACTIONS") {
        let on = value.to_str().is_none_or(|value| {
            let value = value.trim();
            !["", "0", "false", "no", "off"]
                .iter()
                .any(|off| value.eq_ignore_ascii_case(off))
        });
        if on
            && env
                .get("RUNNER_TEMP")
                .is_some_and(|value| !value.is_empty())
        {
            return Place::GitHubActions;
        }
        return Place::OtherCi("GITHUB_ACTIONS");
    }
    for name in [
        "CI",
        "JENKINS_URL",
        "JENKINS_HOME",
        "TEAMCITY_VERSION",
        "TF_BUILD",
        "CODEBUILD_BUILD_ID",
    ] {
        if env.contains_key(name) {
            return Place::OtherCi(name);
        }
    }
    for name in ["SUDO_UID", "SUDO_USER", "DOAS_USER", "PKEXEC_UID"] {
        if env.contains_key(name) {
            return Place::Elevated(name);
        }
    }
    let Some(home) = env.get("HOME").map(Path::new) else {
        return Place::Elevated("HOME");
    };
    if !home.is_absolute() || !home_owned(home) {
        return Place::Elevated("HOME");
    }
    Place::Developer
}

pub(crate) fn place() -> Place {
    let env = NAMES
        .iter()
        .filter_map(|&name| std::env::var_os(name).map(|value| (name, value)))
        .collect();
    classify(&env, |home| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: geteuid has no preconditions.
            std::fs::metadata(home).is_ok_and(|metadata| {
                metadata.is_dir() && metadata.uid() == unsafe { libc::geteuid() }
            })
        }
        #[cfg(not(unix))]
        {
            let _ = home;
            true
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_environment_classification() {
        let home = if cfg!(windows) {
            r"C:\Users\x"
        } else {
            "/home/x"
        };
        type Case<'a> = (&'a [(&'a str, &'a str)], bool, Place);
        let cases: &[Case<'_>] = &[
            (
                &[
                    ("ACT", "true"),
                    ("GITHUB_ACTIONS", "true"),
                    ("RUNNER_TEMP", "/tmp"),
                ],
                true,
                Place::OtherCi("ACT"),
            ),
            (
                &[
                    ("GITHUB_ACTIONS", "true"),
                    ("RUNNER_TEMP", "/tmp"),
                    ("CI", "true"),
                ],
                true,
                Place::GitHubActions,
            ),
            (
                &[("GITHUB_ACTIONS", "false"), ("RUNNER_TEMP", "/tmp")],
                true,
                Place::OtherCi("GITHUB_ACTIONS"),
            ),
            (
                &[("GITHUB_ACTIONS", "true"), ("RUNNER_TEMP", "")],
                true,
                Place::OtherCi("GITHUB_ACTIONS"),
            ),
            (&[("CI", "")], true, Place::OtherCi("CI")),
            (
                &[("SUDO_USER", "x"), ("HOME", home)],
                true,
                Place::Elevated("SUDO_USER"),
            ),
            (&[("HOME", "relative")], true, Place::Elevated("HOME")),
            (&[("HOME", home)], false, Place::Elevated("HOME")),
            (&[("HOME", home)], true, Place::Developer),
            (&[], true, Place::Elevated("HOME")),
        ];
        for (values, owned, expected) in cases {
            let env = values
                .iter()
                .map(|(k, v)| {
                    (
                        NAMES.iter().copied().find(|name| name == k).unwrap(),
                        OsString::from(v),
                    )
                })
                .collect();
            assert_eq!(&classify(&env, |_| *owned), expected, "{values:?}");
        }
    }
}

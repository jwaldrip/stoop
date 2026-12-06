//! POSIX PATH shims for runtimes that cannot use an environment preload.

use super::runtimes::{PathShim, Skip};
use std::path::Path;

fn quote_part(output: &mut String, value: &str) {
    for ch in value.chars() {
        if ch == '\'' {
            output.push_str("'\\''");
        } else {
            output.push(ch);
        }
    }
}

/// Render one shim. Install paths and arguments are shell-quoted as literal data.
pub(crate) fn render(shim: &PathShim, install: &Path) -> Result<String, Skip> {
    if shim.tool.is_empty()
        || shim.tool.contains('/')
        || shim.tool.contains(':')
        || shim.tool.contains('\0')
        || shim.args.iter().any(|arg| arg.contains('\0'))
    {
        return Err(Skip("invalid PATH shim tool or argument"));
    }
    let uses_install = shim.args.iter().any(|arg| arg.contains("{install}"));
    let install = if uses_install {
        let install = install.to_str().ok_or(Skip("hook path is not UTF-8"))?;
        if install.contains('\0') {
            return Err(Skip("invalid hook path"));
        }
        install
    } else {
        ""
    };
    let mut script = String::with_capacity(1900);
    script.push_str("#!/bin/sh\nset -f\n_stoop_tool='");
    quote_part(&mut script, shim.tool);
    script.push_str("'\n");
    script.push_str(
        r#"_stoop_chain=
case ${STOOP_SHIM_CHAIN-} in
    "$$:"*) _stoop_chain=${STOOP_SHIM_CHAIN#*:} ;;
esac
_stoop_depth=0
_stoop_history=$_stoop_chain
while [ -n "$_stoop_history" ]; do
    _stoop_depth=$((_stoop_depth + 1))
    case $_stoop_history in
        *:*) _stoop_history=${_stoop_history#*:} ;;
        *) _stoop_history= ;;
    esac
done
_stoop_path=${PATH-}
while :; do
    case $_stoop_path in
        *:*) _stoop_dir=${_stoop_path%%:*}; _stoop_path=${_stoop_path#*:}; _stoop_more=1 ;;
        *) _stoop_dir=$_stoop_path; _stoop_more=0 ;;
    esac
    [ -n "$_stoop_dir" ] || _stoop_dir=.
    _stoop_candidate=$_stoop_dir/$_stoop_tool
    if [ -f "$_stoop_candidate" ] && [ -x "$_stoop_candidate" ] &&
       ! [ "$_stoop_candidate" -ef "$0" ]; then
        case :$_stoop_chain: in
            *":$_stoop_candidate:"*) ;;
            *)
                if [ -n "$_stoop_chain" ]; then
                    _stoop_chain=$_stoop_chain:$_stoop_candidate
                else
                    _stoop_chain=$_stoop_candidate
                fi
                STOOP_SHIM_CHAIN=$$:$_stoop_chain
                export STOOP_SHIM_CHAIN
                if [ "$_stoop_depth" -ge 8 ]; then
                    exec "$_stoop_candidate" "$@"
                fi
                exec "$_stoop_candidate""#,
    );
    for arg in shim.args {
        script.push_str(" '");
        for (index, part) in arg.split("{install}").enumerate() {
            if index > 0 {
                quote_part(&mut script, install);
            }
            quote_part(&mut script, part);
        }
        script.push('\'');
    }
    script.push_str(
        r#" "$@"
                ;;
        esac
    fi
    [ "$_stoop_more" -eq 1 ] || break
done
printf '%s: not found\n' "$_stoop_tool" >&2
exit 127
"#,
    );
    Ok(script)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::ffi::{OsStr, OsString};
    use std::fs;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::PathBuf;
    use std::process::{Command, Output};
    use std::sync::atomic::{AtomicU64, Ordering};

    const TOOL: &str = "stoop-shim-test-tool";
    static SERIAL: AtomicU64 = AtomicU64::new(0);

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "stoop-shim-path ' [*] {}-{}",
                std::process::id(),
                SERIAL.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(fs::canonicalize(path).unwrap())
        }

        fn dir(&self, name: &str) -> PathBuf {
            let path = self.0.join(name);
            fs::create_dir_all(&path).unwrap();
            path
        }

        fn executable(&self, path: &Path, body: &str) {
            fs::write(path, body).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }

        fn shim(&self, args: &'static [&'static str], install: &Path) -> PathBuf {
            let dir = self.dir("shim");
            let path = dir.join(TOOL);
            let shim = PathShim { tool: TOOL, args };
            self.executable(&path, &render(&shim, install).unwrap());
            path
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct Shell {
        name: &'static str,
        executable: PathBuf,
        prefix: &'static [&'static str],
    }

    fn find_shell(name: &str) -> Option<PathBuf> {
        let path =
            std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin:/usr/sbin:/sbin".into());
        std::env::split_paths(&path).find_map(|dir| {
            let dir = if dir.is_absolute() {
                dir
            } else {
                std::env::current_dir().ok()?.join(dir)
            };
            let candidate = dir.join(name);
            let metadata = fs::metadata(&candidate).ok()?;
            (metadata.is_file() && metadata.permissions().mode() & 0o111 != 0).then_some(candidate)
        })
    }

    fn shells() -> Vec<Shell> {
        let mut required = vec!["sh".to_owned()];
        if std::env::var_os("STOOP_REQUIRE_SHIM_FAKE").as_deref() == Some(OsStr::new("1")) {
            if cfg!(target_os = "linux") {
                required.extend(
                    ["dash", "bash", "zsh", "busybox"]
                        .into_iter()
                        .map(str::to_owned),
                );
            } else if cfg!(target_os = "macos") {
                required.extend(["bash", "zsh"].into_iter().map(str::to_owned));
            }
        }
        if let Some(list) = std::env::var_os("STOOP_REQUIRE_PATH_SHIM_SHELLS") {
            required.extend(
                list.to_str()
                    .expect("shell list must be UTF-8")
                    .split(',')
                    .map(str::trim)
                    .map(str::to_owned),
            );
        }
        let candidates: [(&str, &[&str]); 5] = [
            ("sh", &[]),
            ("dash", &[]),
            ("bash", &["--posix"]),
            ("zsh", &["--emulate", "sh"]),
            ("busybox", &["ash"]),
        ];
        for name in &required {
            assert!(
                candidates.iter().any(|(candidate, _)| candidate == name),
                "unknown required shell: {name}"
            );
        }
        candidates
            .into_iter()
            .filter_map(|(name, prefix)| {
                let executable = if name == "sh" {
                    PathBuf::from("/bin/sh")
                        .is_file()
                        .then(|| PathBuf::from("/bin/sh"))
                } else {
                    find_shell(name)
                };
                match executable {
                    Some(executable) => Some(Shell {
                        name,
                        executable,
                        prefix,
                    }),
                    None => {
                        assert!(
                            !required.iter().any(|required| required == name),
                            "required shell {name} is missing"
                        );
                        eprintln!("PATH shim test: optional shell {name} is unavailable");
                        None
                    }
                }
            })
            .collect()
    }

    fn command(
        shell: &Shell,
        script: &Path,
        cwd: &Path,
        path: &OsStr,
        args: &[OsString],
    ) -> Output {
        Command::new(&shell.executable)
            .args(shell.prefix)
            .arg(script)
            .args(args)
            .current_dir(cwd)
            .env("PATH", path)
            .env("STOOP_PATH_TEST_MARKER", "preserved $value *")
            .env_remove("STOOP_SHIM_CHAIN")
            .output()
            .unwrap()
    }

    fn reference(cwd: &Path, path: &OsStr, args: &[OsString]) -> Output {
        Command::new(TOOL)
            .args(args)
            .current_dir(cwd)
            .env("PATH", path)
            .env("STOOP_PATH_TEST_MARKER", "preserved $value *")
            .env_remove("STOOP_SHIM_CHAIN")
            .output()
            .unwrap()
    }

    fn probe(label: &str) -> String {
        format!("#!/bin/sh\nprintf '%s\\n' '{label}' \"$STOOP_PATH_TEST_MARKER\"\nfor arg do printf '<%s>\\n' \"$arg\"; done\n")
    }

    #[test]
    fn shells_match_execvp_for_path_order_empty_entries_aliases_and_arguments() {
        let fixture = Fixture::new();
        let install = fixture.dir("install ' [*]");
        let shim = fixture.shim(
            &["--hook={install}/path ' q", "literal $HOME * ?"],
            &install,
        );
        let alias = fixture.dir("alias");
        symlink(&shim, alias.join(TOOL)).unwrap();
        let blocked = fixture.dir("blocked");
        fs::write(blocked.join(TOOL), probe("blocked")).unwrap();
        fs::set_permissions(blocked.join(TOOL), fs::Permissions::from_mode(0o644)).unwrap();
        let directory = fixture.dir("directory");
        fs::create_dir(directory.join(TOOL)).unwrap();
        let real = fixture.dir("real");
        fixture.executable(&real.join(TOOL), &probe("real"));
        fixture.executable(&fixture.0.join(TOOL), &probe("current"));

        let args = vec![
            OsString::new(),
            "a b".into(),
            "*".into(),
            "$HOME".into(),
            "-x".into(),
            OsString::from_vec(vec![b'n', 0xff]),
        ];
        let mut expected_args = vec![
            format!("--hook={}/path ' q", install.display()).into(),
            "literal $HOME * ?".into(),
        ];
        expected_args.extend(args.iter().cloned());
        let cases = [
            vec![PathBuf::new(), PathBuf::from("real")],
            vec![
                PathBuf::from("blocked"),
                PathBuf::new(),
                PathBuf::from("real"),
            ],
            vec![
                PathBuf::from("blocked"),
                PathBuf::from("directory"),
                PathBuf::new(),
            ],
            vec![
                PathBuf::from("blocked"),
                PathBuf::from("directory"),
                PathBuf::from("real"),
            ],
            vec![PathBuf::from("real"), PathBuf::from("real"), PathBuf::new()],
        ];
        for case in cases {
            let reference_path = std::env::join_paths(&case).unwrap();
            let expected = reference(&fixture.0, &reference_path, &expected_args);
            assert!(expected.status.success());
            let path = std::env::join_paths(
                [shim.parent().unwrap(), alias.as_path()]
                    .into_iter()
                    .chain(case.iter().map(PathBuf::as_path)),
            )
            .unwrap();
            for shell in shells() {
                let actual = command(&shell, &shim, &fixture.0, &path, &args);
                assert_eq!(
                    actual.status.code(),
                    expected.status.code(),
                    "{}",
                    shell.name
                );
                assert_eq!(actual.stdout, expected.stdout, "{}", shell.name);
                assert_eq!(actual.stderr, expected.stderr, "{}", shell.name);
            }
        }
    }

    #[test]
    fn every_shell_reports_not_found_with_status_127() {
        let fixture = Fixture::new();
        let shim = fixture.shim(&[], &fixture.0);
        let path =
            std::env::join_paths([shim.parent().unwrap(), fixture.dir("empty").as_path()]).unwrap();
        for shell in shells() {
            let output = command(&shell, &shim, &fixture.0, &path, &[]);
            assert_eq!(output.status.code(), Some(127), "{}", shell.name);
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("not found"),
                "{}",
                shell.name
            );
        }
    }

    #[test]
    fn pid_tag_only_skips_candidates_for_the_same_exec_chain() {
        let fixture = Fixture::new();
        let shim = fixture.shim(&[], &fixture.0);
        let first = fixture.dir("first");
        let second = fixture.dir("second");
        fixture.executable(&first.join(TOOL), &probe("first"));
        fixture.executable(&second.join(TOOL), &probe("second"));
        let path =
            std::env::join_paths([shim.parent().unwrap(), first.as_path(), second.as_path()])
                .unwrap();
        let same = Command::new("/bin/sh")
            .arg("-c")
            .arg("STOOP_SHIM_CHAIN=\"$$:$1\"; export STOOP_SHIM_CHAIN; shift; exec /bin/sh \"$@\"")
            .arg("sh")
            .arg(first.join(TOOL))
            .arg(&shim)
            .current_dir(&fixture.0)
            .env("PATH", &path)
            .output()
            .unwrap();
        assert!(same.status.success());
        assert!(same.stdout.starts_with(b"second\n"));
        let stale = Command::new("/bin/sh")
            .arg(&shim)
            .current_dir(&fixture.0)
            .env("PATH", &path)
            .env(
                "STOOP_SHIM_CHAIN",
                format!("0:{}", first.join(TOOL).display()),
            )
            .output()
            .unwrap();
        assert!(stale.status.success());
        assert!(stale.stdout.starts_with(b"first\n"));
    }

    #[test]
    fn chain_depth_caps_injection_at_eight_and_keeps_searching() {
        let fixture = Fixture::new();
        let shim = fixture.shim(&["--injected"], &fixture.0);
        let mut dirs = vec![shim.parent().unwrap().to_path_buf()];
        for n in 0..9 {
            let dir = fixture.dir(&format!("manager-{n}"));
            fixture.executable(&dir.join(TOOL), &format!("#!/bin/sh\nexec {TOOL} \"$@\"\n"));
            dirs.push(dir);
        }
        let final_dir = fixture.dir("final");
        fixture.executable(&final_dir.join(TOOL), &probe("final"));
        dirs.push(final_dir);
        let path = std::env::join_paths(dirs).unwrap();
        for shell in shells() {
            let output = command(&shell, &shim, &fixture.0, &path, &["original".into()]);
            assert!(
                output.status.success(),
                "{}: {}",
                shell.name,
                String::from_utf8_lossy(&output.stderr)
            );
            let output = String::from_utf8(output.stdout).unwrap();
            assert_eq!(output.matches("<--injected>").count(), 8, "{}", shell.name);
            assert!(output.ends_with("<original>\n"), "{}", shell.name);
        }
    }

    #[test]
    fn invalid_tool_and_unrepresentable_install_paths_are_rejected() {
        for tool in ["", "a/b", "a:b", "a\0b"] {
            assert!(render(&PathShim { tool, args: &[] }, Path::new(".")).is_err());
        }
        let path = PathBuf::from(OsString::from_vec(vec![0xff]));
        assert!(render(
            &PathShim {
                tool: TOOL,
                args: &["{install}"]
            },
            &path
        )
        .is_err());
        assert!(render(
            &PathShim {
                tool: TOOL,
                args: &[]
            },
            &path
        )
        .is_ok());
    }
}

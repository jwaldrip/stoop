//! What the recorder writes down: priors, removals and reasons, read from the stored
//! proof JSON of a real run. Linux only, because tracing is.
#![cfg(target_os = "linux")]

mod support;
use support::ClearStoopEnv;

use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn clear_git_env(command: &mut Command) {
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_") {
            command.env_remove(key);
        }
    }
}

struct Ws {
    root: PathBuf,
    tracer: bool,
}

impl Ws {
    fn new(name: &str) -> Ws {
        let root = std::env::temp_dir().join(format!("stoop-record-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(root.with_file_name(format!(
            "{}-store",
            root.file_name().unwrap().to_string_lossy()
        )));
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("in.txt"), "one").unwrap();
        Ws {
            root,
            tracer: support::tracer_pinned(),
        }
    }

    fn write(&self, rel: &str, body: &str) {
        let p = self.root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }

    fn git(&self, args: &[&str]) -> String {
        let mut command = Command::new("git");
        clear_git_env(&mut command);
        let out = command
            .args(args)
            .current_dir(&self.root)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_CONFIG")
            .env_remove("GIT_CONFIG_COUNT")
            .env_remove("GIT_CONFIG_PARAMETERS")
            .env_remove("GIT_ATTR_SOURCE")
            .env_remove("GIT_TEMPLATE_DIR")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn init_git(&self) {
        self.git(&["init", "-q", "--object-format=sha1"]);
    }

    fn commit_all(&self) {
        self.git(&["add", "--all"]);
        self.git(&[
            "-c",
            "user.name=Stoop Test",
            "-c",
            "user.email=stoop@example.org",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "fixture",
        ]);
    }

    /// Makes paths tracked without hashing their content, so no clean filter runs. Untracked
    /// inputs carry no blob id, so a test that expects one tracks its inputs first.
    fn track(&self, paths: &[&str]) {
        let mut args = vec!["add", "--intent-to-add", "--"];
        args.extend_from_slice(paths);
        self.git(&args);
    }

    fn clean(&self) {
        fs::remove_dir_all(&self.root).unwrap();
        fs::remove_dir_all(self.store()).unwrap();
    }

    fn syscall_probe(&self) {
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/recorder_syscalls.c");
        let status = Command::new("cc")
            .arg(source)
            .arg("-o")
            .arg(self.root.join("syscall-probe"))
            .status()
            .unwrap();
        assert!(status.success());
    }

    fn store(&self) -> PathBuf {
        self.root.with_file_name(format!(
            "{}-store",
            self.root.file_name().unwrap().to_string_lossy()
        ))
    }

    /// `stoop run` in the workspace, as a CI step would, with key `t`. Returns (exit, stderr).
    fn sh(&self, script: &str) -> (i32, String) {
        self.sh_in(script, &self.root)
    }

    fn sh_in(&self, script: &str, cwd: &std::path::Path) -> (i32, String) {
        self.sh_with_affinity(script, cwd, false)
    }

    fn sh_with_affinity(&self, script: &str, cwd: &std::path::Path, pin: bool) -> (i32, String) {
        self.sh_with_options(script, cwd, pin, false)
    }

    fn sh_with_options(
        &self,
        script: &str,
        cwd: &std::path::Path,
        pin: bool,
        debug: bool,
    ) -> (i32, String) {
        let mut cmd = if pin {
            let cpu = unsafe { libc::sched_getcpu() };
            assert!(cpu >= 0);
            let mut cmd = Command::new("taskset");
            support::isolate(&mut cmd);
            cmd.args(["-c", &cpu.to_string(), env!("CARGO_BIN_EXE_stoop")]);
            cmd
        } else {
            support::stoop()
        };
        clear_git_env(&mut cmd);
        if debug {
            cmd.env("STOOP_DEBUG", "1");
        }
        cmd.arg("run");
        support::add_tracer(&mut cmd, self.tracer);
        let out = cmd
            .args([
                "--root",
                self.root.to_str().unwrap(),
                "--key",
                "t",
                "--",
                "sh",
                "-c",
                script,
            ])
            .current_dir(cwd)
            .env("STOOP_STORE", self.store())
            .env("HOME", self.store().join("home"))
            .env("XDG_CONFIG_HOME", self.store().join("xdg"))
            .env_remove("GIT_CONFIG")
            .env_remove("GIT_CONFIG_GLOBAL")
            .env_remove("GIT_CONFIG_SYSTEM")
            .env_remove("GIT_CONFIG_NOSYSTEM")
            .env_remove("GIT_CONFIG_COUNT")
            .env_remove("GIT_CONFIG_PARAMETERS")
            .env_remove("GIT_ATTR_SOURCE")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
            .env_remove("STOOP_FULL")
            .env_remove("STOOP_OFF")
            .env_remove("GITHUB_ACTIONS")
            .env_remove("RUNNER_TEMP")
            .env_remove("STOOP_MATRIX")
            .env_remove("STOOP_SYNC")
            .env_remove("STOOP_SYNC_WRITE")
            .env_remove("STOOP_ENV_SALT")
            .output()
            .unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn explain(&self, script: &str) -> (i32, String) {
        let mut command = support::stoop();
        clear_git_env(&mut command);
        command.arg("explain");
        support::add_tracer(&mut command, self.tracer);
        let output = command
            .arg("--root")
            .arg(&self.root)
            .args(["--key", "t", "--", "sh", "-c", script])
            .current_dir(&self.root)
            .env("STOOP_STORE", self.store())
            .env("HOME", self.store().join("home"))
            .env("XDG_CONFIG_HOME", self.store().join("xdg"))
            .env_remove("STOOP_FULL")
            .env_remove("STOOP_OFF")
            .env_remove("GITHUB_ACTIONS")
            .env_remove("RUNNER_TEMP")
            .env_remove("STOOP_SYNC")
            .env_remove("STOOP_SYNC_WRITE")
            .env_remove("STOOP_ENV_SALT")
            .output()
            .unwrap();
        (
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }

    /// The newest proof stored under key `t`. Panics when the run recorded nothing.
    fn proof(&self) -> Value {
        let file = self.store().join("proofs").join("t.json");
        let v: Value = serde_json::from_slice(&fs::read(&file).expect("a proof was recorded"))
            .expect("the proof file is JSON");
        v["proofs"][0].clone()
    }
}

/// Run `script` and return the newest proof, asserting the run passed and was recorded.
fn recorded(w: &Ws, script: &str) -> Value {
    let (code, err) = w.sh(script);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("stoop: recorded"), "not recorded: {err}");
    w.proof()
}

/// (path, id) pairs of a proof array field (`inputs`, `outputs`, `priors`).
fn pairs(p: &Value, field: &str) -> Vec<(String, String)> {
    p[field]
        .as_array()
        .unwrap_or_else(|| panic!("{field} is missing"))
        .iter()
        .map(|e| {
            (
                e["path"].as_str().unwrap().to_string(),
                e["id"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn prior(p: &Value, path: &str) -> Option<String> {
    pairs(p, "priors")
        .into_iter()
        .find(|(k, _)| k == path)
        .map(|(_, id)| id)
}

fn reasons(p: &Value) -> Vec<String> {
    p["unplannable"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap().to_string())
        .collect()
}

fn has_reason(p: &Value, needle: &str) -> bool {
    reasons(p).iter().any(|r| r.contains(needle))
}

fn assert_symlink_write(proof: &Value, link: &str, target: &str, contents: &[u8]) {
    if support::observer() == support::Observer::Overlay {
        assert!(
            pairs(proof, "outputs").contains(&(target.into(), format!("f:{}", hash(contents)))),
            "{proof}"
        );
        assert!(
            !has_reason(proof, &format!("wrote through the symlink {link}")),
            "{proof}"
        );
    } else {
        assert!(
            has_reason(proof, &format!("wrote through the symlink {link}")),
            "{proof}"
        );
    }
}

fn removed(p: &Value) -> Vec<String> {
    p["removed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap().to_string())
        .collect()
}

fn hash(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

fn entry<'a>(proof: &'a Value, field: &str, path: &str) -> &'a Value {
    proof[field]
        .as_array()
        .unwrap_or_else(|| panic!("{field} is missing"))
        .iter()
        .find(|item| item["path"].as_str() == Some(path))
        .unwrap_or_else(|| panic!("missing {field} entry {path}: {}", proof[field]))
}

fn assert_blob_oid(proof: &Value, field: &str, path: &str, git_oid: &str) {
    let expected = format!("sha1:{git_oid}");
    let item = entry(proof, field, path);
    if field == "priors"
        && proof["provenance"]["tracer"]
            .as_str()
            .is_some_and(|tracer| tracer.starts_with("overlay-"))
    {
        assert_unknown_oid_basis(item);
        return;
    }
    assert_eq!(item["oid"].as_str(), Some(expected.as_str()), "{item}");
    let basis = item["oid_basis"]
        .as_object()
        .expect("OID requires an attribute basis");
    for name in [
        "text",
        "eol",
        "filter",
        "ident",
        "working_tree_encoding",
        "export_subst",
        "crlf",
    ] {
        let value = basis[name].as_str().unwrap();
        assert_eq!(value, "unspecified", "{item}");
    }
    assert!(
        matches!(basis["autocrlf"].as_str(), Some("unset" | "false")),
        "{item}"
    );
}

fn assert_no_oid(item: &Value) {
    assert!(item["oid"].is_null(), "{item}");
}

fn assert_unknown_oid_basis(item: &Value) {
    assert_no_oid(item);
    assert!(item.get("oid_basis").is_none(), "{item}");
}

fn assert_known_conversion(item: &Value) {
    assert_no_oid(item);
    assert!(item["oid_basis"].is_object(), "{item}");
}

#[test]
fn git_root_records_blob_ids_for_file_inputs_and_symlink_targets() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    for gitdir_file in [false, true] {
        let w = Ws::new(if gitdir_file {
            "oid-input-gitdir-file"
        } else {
            "oid-input-gitdir"
        });
        w.write("a.txt", "alpha\n");
        w.write("bin/x.sh", "#!/bin/sh\nexit 0\n");
        w.write("target.txt", "target\n");
        w.write("empty.txt", "");
        w.write("dirty.txt", "committed\n");
        w.write("prior.txt", "before\n");
        fs::set_permissions(w.root.join("bin/x.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        symlink("target.txt", w.root.join("alias.txt")).unwrap();
        symlink("/etc/passwd", w.root.join("outside-link")).unwrap();
        w.init_git();
        w.commit_all();
        if gitdir_file {
            fs::rename(w.root.join(".git"), w.root.join(".git-dir")).unwrap();
            w.write(".git", "gitdir: .git-dir\n");
        }
        w.write("dirty.txt", "working tree\n");

        let p = recorded(
            &w,
            "cat a.txt bin/x.sh alias.txt dirty.txt empty.txt /etc/passwd outside-link >/dev/null && ls bin >/dev/null && test ! -e missing.txt && printf 'after\\n' > prior.txt",
        );
        for (path, contents, kind) in [
            ("a.txt", "alpha\n", "f"),
            ("bin/x.sh", "#!/bin/sh\nexit 0\n", "x"),
            ("target.txt", "target\n", "f"),
            ("empty.txt", "", "f"),
        ] {
            let item = entry(&p, "inputs", path);
            let id = format!("{kind}:{}", hash(contents.as_bytes()));
            assert_eq!(item["id"].as_str(), Some(id.as_str()), "{item}");
            let tree_path = format!("HEAD:{path}");
            let oid = w.git(&["rev-parse", &tree_path]);
            if gitdir_file {
                assert_unknown_oid_basis(item);
            } else {
                assert_blob_oid(&p, "inputs", path, &oid);
            }
        }

        let dirty = entry(&p, "inputs", "dirty.txt");
        let dirty_id = format!("f:{}", hash(b"working tree\n"));
        assert_eq!(dirty["id"].as_str(), Some(dirty_id.as_str()), "{dirty}");
        let dirty_oid = w.git(&["hash-object", "--no-filters", "dirty.txt"]);
        assert_ne!(dirty_oid, w.git(&["rev-parse", "HEAD:dirty.txt"]));
        if gitdir_file {
            assert_unknown_oid_basis(dirty);
        } else {
            assert_blob_oid(&p, "inputs", "dirty.txt", &dirty_oid);
        }
        let prior = entry(&p, "priors", "prior.txt");
        assert_eq!(prior["id"], format!("f:{}", hash(b"before\n")));
        if gitdir_file {
            assert_unknown_oid_basis(prior);
        } else {
            let oid = w.git(&["rev-parse", "HEAD:prior.txt"]);
            assert_blob_oid(&p, "priors", "prior.txt", &oid);
        }

        for (path, target) in [
            ("alias.txt", "l:target.txt"),
            ("outside-link", "l:/etc/passwd"),
        ] {
            let link = entry(&p, "inputs", path);
            assert_eq!(link["id"].as_str(), Some(target), "{link}");
            assert_no_oid(link);
        }
        let directory = entry(&p, "inputs", "bin");
        assert!(
            directory["id"].as_str().unwrap().starts_with("dl:"),
            "{directory}"
        );
        assert_no_oid(directory);
        let missing = entry(&p, "inputs", "missing.txt");
        assert_eq!(missing["id"].as_str(), Some("a"), "{missing}");
        assert_no_oid(missing);
        if support::observer() == support::Observer::Overlay {
            assert!(
                !pairs(&p, "inputs")
                    .iter()
                    .any(|(path, _)| path == "/etc/passwd"),
                "{p}"
            );
        } else {
            let outside = entry(&p, "inputs", "/etc/passwd");
            assert!(
                outside["id"].as_str().unwrap().starts_with("f:"),
                "{outside}"
            );
            assert_no_oid(outside);
        }
        w.clean();
    }
}

#[test]
fn prior_blob_attributes_are_queried_once_for_128_overwrites() {
    use std::os::unix::fs::PermissionsExt;

    let w = Ws::new("oid-prior-batch");
    w.init_git();
    for i in 0..128 {
        w.write(&format!("prior/{i:03}.txt"), "before\n");
    }
    w.commit_all();
    let oid = w.git(&["hash-object", "--no-filters", "prior/000.txt"]);

    let path = std::env::var_os("PATH").expect("PATH for Git");
    let real_git = std::env::split_paths(&path)
        .map(|dir| dir.join("git"))
        .find(|path| {
            fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
        .and_then(|path| fs::canonicalize(path).ok())
        .expect("executable Git");
    let store = w.store();
    let bin = store.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let wrapper = bin.join("git");
    fs::write(
        &wrapper,
        "#!/bin/sh\n\
         printf '%s\\n' invocation >> \"$STOOP_TEST_GIT_LOG\"\n\
         for arg in \"$@\"; do\n\
           case \"$arg\" in\n\
             check-attr) printf '%s\\n' check-attr >> \"$STOOP_TEST_GIT_LOG\" ;;\n\
             --list) printf '%s\\n' config-list >> \"$STOOP_TEST_GIT_LOG\" ;;\n\
           esac\n\
         done\n\
         exec \"$STOOP_TEST_REAL_GIT\" \"$@\"\n",
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    let log = store.join("git-invocations");
    let path =
        std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(&path))).unwrap();
    let out = support::stoop()
        .clear_stoop_env()
        .env("PATH", path)
        .env("HOME", store.join("home"))
        .env("XDG_CONFIG_HOME", store.join("xdg"))
        .env("STOOP_STORE", &store)
        .env("STOOP_TEST_REAL_GIT", real_git)
        .env("STOOP_TEST_GIT_LOG", &log)
        .current_dir(&w.root)
        .args([
            "run",
            "--root",
            w.root.to_str().unwrap(),
            "--key",
            "t",
            "--",
            "sh",
            "-c",
            "for f in prior/*; do printf after > \"$f\"; done",
        ])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(err.contains("stoop: recorded "), "{err}");
    let p = w.proof();
    for i in 0..128 {
        let path = format!("prior/{i:03}.txt");
        let item = entry(&p, "priors", &path);
        assert_eq!(item["id"], format!("f:{}", hash(b"before\n")));
        assert_blob_oid(&p, "priors", &path, &oid);
    }
    let invocations = fs::read_to_string(log).unwrap();
    let total = invocations
        .lines()
        .filter(|line| *line == "invocation")
        .count();
    assert!(
        total <= 16,
        "{total} Git processes for 128 priors: {invocations}"
    );
    assert_eq!(
        invocations
            .lines()
            .filter(|line| *line == "config-list")
            .count(),
        1,
        "{invocations}"
    );
    assert_eq!(
        invocations
            .lines()
            .filter(|line| *line == "check-attr")
            .count(),
        1,
        "{invocations}"
    );
    w.clean();
}

#[test]
fn inherited_git_environment_declines_unless_it_is_harmless() {
    for (name, override_var, expect_oid) in [
        ("clean", None, true),
        ("pager", Some(("GIT_PAGER", "cat")), true),
        ("editor", Some(("GIT_EDITOR", "true")), true),
        (
            "sequence-editor",
            Some(("GIT_SEQUENCE_EDITOR", "true")),
            true,
        ),
        ("prompt", Some(("GIT_TERMINAL_PROMPT", "0")), true),
        ("askpass", Some(("GIT_ASKPASS", "true")), true),
        ("merge-autoedit", Some(("GIT_MERGE_AUTOEDIT", "no")), true),
        ("global", Some(("GIT_CONFIG_GLOBAL", "/dev/null")), false),
        ("count", Some(("GIT_CONFIG_COUNT", "0")), false),
        ("attributes", Some(("GIT_ATTR_SOURCE", "HEAD")), false),
        ("directory", Some(("GIT_DIR", "/nonexistent")), false),
        ("unknown", Some(("GIT_CUSTOM_UNRECOGNIZED", "1")), false),
    ] {
        let w = Ws::new(&format!("oid-git-env-{name}"));
        w.init_git();
        w.write("prior.txt", "before\n");
        w.commit_all();
        let input_oid = w.git(&["hash-object", "--no-filters", "in.txt"]);
        let prior_oid = w.git(&["hash-object", "--no-filters", "prior.txt"]);
        let store = w.store();
        let mut command = support::stoop();
        command
            .clear_stoop_env()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", store.join("home"))
            .env("XDG_CONFIG_HOME", store.join("xdg"))
            .env("STOOP_STORE", &store)
            .current_dir(&w.root)
            .args([
                "run",
                "--root",
                w.root.to_str().unwrap(),
                "--key",
                "t",
                "--",
                "sh",
                "-c",
                "cat in.txt >/dev/null; printf after > prior.txt",
            ]);
        if let Some((key, value)) = override_var {
            command.env(key, value);
        }
        let out = command.output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{name}: {err}");
        assert!(err.contains("stoop: recorded "), "{name}: {err}");
        let p = w.proof();
        if expect_oid {
            assert_blob_oid(&p, "inputs", "in.txt", &input_oid);
            assert_blob_oid(&p, "priors", "prior.txt", &prior_oid);
        } else {
            assert_unknown_oid_basis(entry(&p, "inputs", "in.txt"));
            assert_unknown_oid_basis(entry(&p, "priors", "prior.txt"));
        }
        w.clean();
    }
}

#[test]
fn submodule_descendants_do_not_use_the_parent_git_attributes() {
    let child = Ws::new("oid-submodule-child");
    child.init_git();
    child.write("read.txt", "child read\n");
    child.write("prior.txt", "child prior\n");
    child.commit_all();

    let w = Ws::new("oid-submodule-parent");
    w.init_git();
    w.git(&[
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "add",
        "-q",
        child.root.to_str().unwrap(),
        "sub",
    ]);
    w.commit_all();
    let parent_oid = w.git(&["hash-object", "--no-filters", "in.txt"]);
    let p = recorded(
        &w,
        "cat in.txt sub/read.txt >/dev/null; printf after > sub/prior.txt",
    );
    assert_blob_oid(&p, "inputs", "in.txt", &parent_oid);
    for (field, path, bytes) in [
        ("inputs", "sub/read.txt", b"child read\n".as_slice()),
        ("priors", "sub/prior.txt", b"child prior\n".as_slice()),
    ] {
        let item = entry(&p, field, path);
        assert_eq!(item["id"], format!("f:{}", hash(bytes)));
        assert_unknown_oid_basis(item);
    }
    w.clean();
    fs::remove_dir_all(&child.root).unwrap();
}

#[test]
fn git_root_records_original_content_prior_but_never_output_blob_ids() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let w = Ws::new("oid-priors");
    w.write("config.txt", "old\n");
    w.write("executable.sh", "echo old\n");
    fs::set_permissions(
        w.root.join("executable.sh"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    symlink("config.txt", w.root.join("link")).unwrap();
    fs::create_dir(w.root.join("empty-dir")).unwrap();
    w.init_git();
    w.commit_all();
    let p = recorded(
        &w,
        "printf 'new\\n' > config.txt && chmod -x executable.sh && rmdir empty-dir && echo output > built.txt",
    );

    for (path, old, kind) in [
        ("config.txt", "old\n", "f"),
        ("executable.sh", "echo old\n", "x"),
    ] {
        let item = entry(&p, "priors", path);
        let id = format!("{kind}:{}", hash(old.as_bytes()));
        assert_eq!(item["id"].as_str(), Some(id.as_str()), "{item}");
        let tree_path = format!("HEAD:{path}");
        let old_oid = w.git(&["rev-parse", &tree_path]);
        assert_blob_oid(&p, "priors", path, &old_oid);
    }
    assert_ne!(
        w.git(&["hash-object", "--no-filters", "config.txt"]),
        w.git(&["rev-parse", "HEAD:config.txt"])
    );
    for (path, id) in [("empty-dir", "a"), ("built.txt", "a")] {
        let item = entry(&p, "priors", path);
        assert_eq!(item["id"].as_str(), Some(id), "{item}");
        assert_no_oid(item);
    }
    for path in ["config.txt", "executable.sh", "built.txt"] {
        assert_no_oid(entry(&p, "outputs", path));
    }
    let outputs = p["outputs"].as_array().unwrap();
    assert!(!outputs.is_empty(), "{p}");
    for output in outputs {
        assert_no_oid(output);
    }
    for item in p["priors"].as_array().unwrap() {
        let id = item["id"].as_str().unwrap();
        if !id.starts_with("f:") && !id.starts_with("x:") {
            assert_no_oid(item);
        }
    }
    fs::remove_file(w.store().join("proofs/t.json")).unwrap();
    let link_proof = recorded(&w, "rm link");
    let link = entry(&link_proof, "priors", "link");
    assert_eq!(link["id"], "l:config.txt");
    assert_unknown_oid_basis(link);
    w.clean();
}

#[test]
fn owner_change_makes_every_oid_of_its_run_unknown() {
    let w = Ws::new("oid-chown");
    w.init_git();
    w.commit_all();
    w.syscall_probe();
    let p = recorded(
        &w,
        "cat in.txt >/dev/null && ./syscall-probe chown-same in.txt",
    );
    if support::observer() == support::Observer::Overlay {
        assert_eq!(prior(&p, "in.txt"), Some(format!("f:{}", hash(b"one"))));
        assert!(
            pairs(&p, "outputs").contains(&("in.txt".into(), format!("f:{}", hash(b"one")))),
            "{p}"
        );
    } else {
        assert_unknown_oid_basis(entry(&p, "inputs", "in.txt"));
    }
    w.clean();
}

#[test]
fn fchown_makes_every_oid_of_its_run_unknown() {
    let w = Ws::new("oid-fchown");
    w.init_git();
    w.commit_all();
    w.syscall_probe();
    let p = recorded(
        &w,
        "cat in.txt >/dev/null && ./syscall-probe fchown-same in.txt",
    );
    if support::observer() == support::Observer::Overlay {
        assert_eq!(prior(&p, "in.txt"), Some(format!("f:{}", hash(b"one"))));
        assert!(
            pairs(&p, "outputs").contains(&("in.txt".into(), format!("f:{}", hash(b"one")))),
            "{p}"
        );
    } else {
        assert_unknown_oid_basis(entry(&p, "inputs", "in.txt"));
    }
    w.clean();
}

#[test]
fn sed_in_place_is_an_uncertain_owner_change() {
    let w = Ws::new("oid-sed-owner");
    w.init_git();
    w.commit_all();
    let p = recorded(&w, "sed -i s/one/two/ in.txt");
    assert_unknown_oid_basis(entry(&p, "priors", "in.txt"));
    w.clean();
}

#[test]
fn special_node_creation_makes_every_oid_of_its_run_unknown() {
    let w = Ws::new("oid-mknod");
    w.init_git();
    w.commit_all();
    let p = recorded(&w, "cat in.txt >/dev/null && mkfifo pipe.node");
    if support::observer() == support::Observer::Overlay {
        let oid = w.git(&["rev-parse", "HEAD:in.txt"]);
        assert_blob_oid(&p, "inputs", "in.txt", &oid);
    } else {
        assert_unknown_oid_basis(entry(&p, "inputs", "in.txt"));
    }
    w.clean();
}

#[test]
fn root_without_git_records_no_blob_ids() {
    let w = Ws::new("oid-no-git");
    assert!(!w.root.join(".git").exists());
    w.write("config.txt", "old\n");
    let p = recorded(
        &w,
        "cat in.txt >/dev/null; printf 'new\\n' > config.txt; printf 'out\\n' > built.txt",
    );
    assert_eq!(
        entry(&p, "inputs", "in.txt")["id"].as_str(),
        Some(format!("f:{}", hash(b"one")).as_str())
    );
    assert_eq!(
        entry(&p, "priors", "config.txt")["id"].as_str(),
        Some(format!("f:{}", hash(b"old\n")).as_str())
    );
    entry(&p, "outputs", "built.txt");
    for field in ["inputs", "priors", "outputs"] {
        let items = p[field].as_array().unwrap();
        assert!(!items.is_empty(), "{field}: {p}");
        for item in items {
            assert_unknown_oid_basis(item);
        }
    }
    w.clean();
}

#[test]
fn git_conversion_attributes_omit_input_and_prior_oids_without_running_filters() {
    use std::os::unix::fs::symlink;

    let w = Ws::new("oid-conversions");
    w.init_git();
    w.write(".git/info/attributes", "");
    for name in ["poison", "unset", "unspecified"] {
        w.git(&[
            "config",
            "--local",
            &format!("filter.{name}.clean"),
            "touch .git/clean-filter-ran; cat",
        ]);
    }
    let cases: &[(&str, &str, &[u8])] = &[
        ("text", "text", b"one\r\ntwo\r\n"),
        ("text-auto", "text=auto", b"one\r\ntwo\r\n"),
        ("legacy-crlf", "crlf", b"one\r\ntwo\r\n"),
        ("legacy-crlf-input", "crlf=input", b"one\r\ntwo\r\n"),
        ("eol-crlf", "eol=crlf", b"one\r\ntwo\r\n"),
        ("eol-lf", "eol=lf", b"one\r\ntwo\r\n"),
        ("filter", "filter=poison", b"filter data\n"),
        ("filter-unset", "filter=unset", b"filter data\n"),
        ("filter-unspecified", "filter=unspecified", b"filter data\n"),
        ("filter-prefixed", "filter=present:unset", b"filter data\n"),
        ("ident", "ident", b"$Id: recorded $\n"),
        ("encoding", "working-tree-encoding=UTF-16LE", b"x\0\r\0\n\0"),
        ("export-subst", "export-subst", b"$Format:%H$\n"),
        (
            "negative",
            "-text -eol -filter -ident -working-tree-encoding -export-subst -crlf",
            b"plain\n",
        ),
    ];
    let mut attributes = String::new();
    let mut script = String::from("set -e; ");
    for (name, attribute, bytes) in cases {
        let input = format!("input-{name}");
        let prior = format!("prior-{name}");
        attributes.push_str(&format!("{input} {attribute}\n{prior} {attribute}\n"));
        fs::write(w.root.join(&input), bytes).unwrap();
        fs::write(w.root.join(&prior), bytes).unwrap();
        script.push_str(&format!(
            "cat {input} >/dev/null; printf 'new\\n' > {prior}; "
        ));
    }
    w.write("input-plain", "plain\r\n");
    w.write("prior-plain", "plain\r\n");
    symlink("input-text", w.root.join("alias-to-text")).unwrap();
    symlink("input-plain", w.root.join("alias-to-plain")).unwrap();
    attributes.push_str("input-plain !text\nprior-plain !text\nalias-to-plain filter=poison\n");
    w.write(".gitattributes", &attributes);
    let tracked: Vec<String> = cases
        .iter()
        .flat_map(|(name, _, _)| [format!("input-{name}"), format!("prior-{name}")])
        .chain(
            [
                "input-plain",
                "prior-plain",
                "alias-to-text",
                "alias-to-plain",
            ]
            .map(str::to_owned),
        )
        .collect();
    w.track(&tracked.iter().map(String::as_str).collect::<Vec<_>>());
    script.push_str(
        "cat input-plain alias-to-text alias-to-plain >/dev/null; printf 'new\\n' > prior-plain",
    );

    let p = recorded(&w, &script);
    for (name, _, bytes) in cases {
        let id = format!("f:{}", hash(bytes));
        let input = entry(&p, "inputs", &format!("input-{name}"));
        let prior = entry(&p, "priors", &format!("prior-{name}"));
        assert_eq!(input["id"].as_str(), Some(id.as_str()), "{input}");
        assert_eq!(prior["id"].as_str(), Some(id.as_str()), "{prior}");
        assert_known_conversion(input);
        if support::observer() == support::Observer::Overlay {
            assert_unknown_oid_basis(prior);
        } else {
            assert_known_conversion(prior);
            assert_eq!(input["oid_basis"], prior["oid_basis"], "{name}");
        }
        let (field, value) = match *name {
            "text" => ("text", "present:set"),
            "text-auto" => ("text", "auto"),
            "legacy-crlf" => ("crlf", "present:set"),
            "legacy-crlf-input" => ("crlf", "input"),
            "eol-crlf" => ("eol", "crlf"),
            "eol-lf" => ("eol", "lf"),
            "filter" => ("filter", "poison"),
            "filter-unset" => ("filter", "present:unset"),
            "filter-unspecified" => ("filter", "present:unspecified"),
            "filter-prefixed" => ("filter", "present:present:unset"),
            "ident" => ("ident", "present:set"),
            "encoding" => ("working_tree_encoding", "UTF-16LE"),
            "export-subst" => ("export_subst", "present:set"),
            "negative" => ("text", "present:unset"),
            _ => unreachable!(),
        };
        assert_eq!(input["oid_basis"][field], value, "{name}: {input}");
        assert_no_oid(entry(&p, "outputs", &format!("prior-{name}")));
    }
    for field in [
        "text",
        "eol",
        "filter",
        "ident",
        "working_tree_encoding",
        "export_subst",
        "crlf",
    ] {
        assert_eq!(
            entry(&p, "inputs", "input-negative")["oid_basis"][field],
            "present:unset"
        );
    }
    for alias in ["alias-to-text", "alias-to-plain"] {
        let link = entry(&p, "inputs", alias);
        assert!(link["id"].as_str().unwrap().starts_with("l:"), "{link}");
        assert_no_oid(link);
    }
    let plain_oid = w.git(&["hash-object", "--no-filters", "input-plain"]);
    assert_blob_oid(&p, "inputs", "input-plain", &plain_oid);
    assert_blob_oid(&p, "priors", "prior-plain", &plain_oid);
    assert_eq!(
        entry(&p, "inputs", "input-plain")["oid_basis"]["text"],
        "unspecified"
    );
    assert_eq!(
        entry(&p, "inputs", "input-plain")["oid_basis"]["autocrlf"],
        "unset"
    );
    // These paths have built-in conversions only, never a configured clean driver.
    for name in [
        "text",
        "text-auto",
        "legacy-crlf",
        "legacy-crlf-input",
        "eol-crlf",
        "eol-lf",
        "ident",
        "encoding",
    ] {
        let path = format!("input-{name}");
        let raw = w.git(&["hash-object", "--no-filters", &path]);
        let converted = w.git(&["hash-object", &format!("--path={path}"), &path]);
        assert_ne!(raw, converted, "{path}");
    }
    assert!(!w.root.join(".git/clean-filter-ran").exists());
    w.clean();
}

#[test]
fn core_autocrlf_only_allows_unset_or_false_for_inputs_and_priors() {
    for (name, setting, safe) in [
        ("absent", None, true),
        ("false", Some("false"), true),
        ("true", Some("true"), false),
        ("input", Some("input"), false),
        ("invalid", Some("invalid"), false),
    ] {
        let w = Ws::new(&format!("oid-autocrlf-{name}"));
        w.init_git();
        w.write("input.txt", "one\r\ntwo\r\n");
        w.write("prior.txt", "one\r\ntwo\r\n");
        w.track(&["input.txt", "prior.txt"]);
        if let Some(setting) = setting {
            w.git(&["config", "--local", "core.autocrlf", setting]);
        }
        if name == "invalid" {
            let (code, stderr) = w.sh("cat input.txt >/dev/null; printf 'new\\n' > prior.txt");
            assert_eq!(code, 0, "{stderr}");
            assert!(
                stderr.contains("not recorded: cannot list the Git index"),
                "{stderr}"
            );
            assert_eq!(
                fs::read_to_string(w.root.join("prior.txt")).unwrap(),
                "new\n"
            );
            w.clean();
            continue;
        }
        let p = recorded(&w, "cat input.txt >/dev/null; printf 'new\\n' > prior.txt");
        let id = format!("f:{}", hash(b"one\r\ntwo\r\n"));
        for (field, path) in [("inputs", "input.txt"), ("priors", "prior.txt")] {
            let item = entry(&p, field, path);
            assert_eq!(item["id"].as_str(), Some(id.as_str()), "{item}");
            if field == "priors" && support::observer() == support::Observer::Overlay {
                assert_unknown_oid_basis(item);
                continue;
            }
            if safe {
                let oid = w.git(&["hash-object", "--no-filters", "input.txt"]);
                assert_blob_oid(&p, field, path, &oid);
                assert_eq!(item["oid_basis"]["autocrlf"], setting.unwrap_or("unset"));
            } else {
                assert_no_oid(item);
                if name != "invalid" {
                    assert_known_conversion(item);
                    assert_eq!(item["oid_basis"]["autocrlf"], setting.unwrap());
                }
            }
        }
        assert_no_oid(entry(&p, "outputs", "prior.txt"));
        w.clean();
    }
}

#[test]
fn symlink_targets_use_physical_path_attributes() {
    use std::os::unix::fs::symlink;

    for (kind, alias) in [
        ("file", "alias.txt"),
        ("directory", "alias-dir/content.txt"),
    ] {
        for target_is_converted in [false, true] {
            let w = Ws::new(&format!(
                "oid-physical-attributes-{kind}-{target_is_converted}"
            ));
            w.init_git();
            w.write("real/content.txt", "one\r\ntwo\r\n");
            w.track(&["real/content.txt"]);
            if kind == "file" {
                symlink("real/content.txt", w.root.join("alias.txt")).unwrap();
            } else {
                symlink("real", w.root.join("alias-dir")).unwrap();
            }
            let converted = if target_is_converted {
                "real/content.txt"
            } else {
                alias
            };
            w.write(".gitattributes", &format!("{converted} text\n"));
            let p = recorded(&w, &format!("cat {alias} >/dev/null"));
            let target = entry(&p, "inputs", "real/content.txt");
            assert_eq!(
                target["id"].as_str(),
                Some(format!("f:{}", hash(b"one\r\ntwo\r\n")).as_str())
            );
            if target_is_converted {
                assert_known_conversion(target);
            } else {
                let oid = w.git(&["hash-object", "--no-filters", "real/content.txt"]);
                assert_blob_oid(&p, "inputs", "real/content.txt", &oid);
            }
            w.clean();
        }
    }
}

#[test]
// The overlay invalidates OIDs when a watched source changes or a watched name is written.
fn changing_attribute_sources_drops_previously_captured_oids() {
    let mut failures = Vec::new();
    for (name, mutation) in [
        ("root", "printf '# changed\\n' > .gitattributes"),
        ("nested", "printf '# changed\\n' > nested/.gitattributes"),
        ("remove", "rm nested/.gitattributes"),
        (
            "rename-file",
            "mv nested/.gitattributes nested/attributes.old",
        ),
        ("rename-directory", "mv nested moved"),
        ("retarget-symlink", "ln -sfn . alias"),
        ("git-config", "printf '\\n# changed\\n' >> .git/config"),
    ] {
        let w = Ws::new(&format!("oid-changed-attributes-{name}"));
        w.init_git();
        w.write(".gitattributes", "# initial\n");
        w.write("nested/.gitattributes", "# initial\n");
        std::os::unix::fs::symlink("nested", w.root.join("alias")).unwrap();
        w.write(".stoopignore", ".git\n");
        w.write("prior.txt", "before\n");
        w.write("nested/tracked.txt", "tracked\n");
        w.track(&["in.txt", "prior.txt", "nested/tracked.txt"]);
        let p = recorded(
            &w,
            &format!("cat in.txt >/dev/null; printf 'after\\n' > prior.txt; {mutation}"),
        );
        let input = entry(&p, "inputs", "in.txt");
        let prior = entry(&p, "priors", "prior.txt");
        assert_eq!(
            input["id"].as_str(),
            Some(format!("f:{}", hash(b"one")).as_str())
        );
        assert_eq!(
            prior["id"].as_str(),
            Some(format!("f:{}", hash(b"before\n")).as_str())
        );
        for (field, item) in [("input", input), ("prior", prior)] {
            if !item["oid"].is_null() || item.get("oid_basis").is_some() {
                failures.push(format!("{name} {field}: {item}"));
            }
        }
        w.clean();
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
#[ignore = "removed in Z1"]
fn tracer_conservatively_invalidates_oid_for_directory_and_link_attempts() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    for (name, mutation) in [
        (
            "remove-nonempty-directory",
            "rmdir nested 2>/dev/null || true",
        ),
        ("create-symlink", "ln -s nested new-alias"),
        ("remove-symlink", "rm alias"),
    ] {
        let w = Ws::new(&format!("oid-tracer-attributes-{name}"));
        w.init_git();
        w.write("nested/.gitattributes", "# initial\n");
        w.write("nested/tracked.txt", "tracked\n");
        std::os::unix::fs::symlink("nested", w.root.join("alias")).unwrap();
        w.track(&["in.txt", "nested/tracked.txt"]);
        let p = recorded(&w, &format!("cat in.txt >/dev/null; {mutation}"));
        assert_unknown_oid_basis(entry(&p, "inputs", "in.txt"));
        w.clean();
    }
}

#[test]
fn separate_git_dir_attribute_write_invalidates_oid_evidence() {
    let w = Ws::new("oid-separate-gitdir");
    w.init_git();
    fs::rename(w.root.join(".git"), w.root.join("administrative")).unwrap();
    w.write(".git", "gitdir: administrative\n");
    w.write("administrative/info/attributes", "# initial\n");
    let p = recorded(
        &w,
        "cat in.txt >/dev/null; printf '# changed\\n' > administrative/info/attributes",
    );
    assert_unknown_oid_basis(entry(&p, "inputs", "in.txt"));
    w.clean();
}

/// A committed workspace whose one tracked input is `in.txt`, with that input's git blob id.
fn committed_input(name: &str) -> (Ws, String) {
    let w = Ws::new(name);
    w.init_git();
    w.commit_all();
    let oid = w.git(&["rev-parse", "HEAD:in.txt"]);
    (w, oid)
}

/// Create files and directories beside the run: under its HOME (`H:`), its XDG_CONFIG_HOME
/// (`X:`) or the repository (`R:`). A `None` body makes a directory.
fn seed(w: &Ws, entries: &[(&str, Option<&str>)]) {
    // Every run has these two directories, so a script may name them without seeding them.
    fs::create_dir_all(w.store().join("home")).unwrap();
    fs::create_dir_all(w.store().join("xdg")).unwrap();
    for (spec, body) in entries {
        let path = if let Some(rest) = spec.strip_prefix("H:") {
            w.store().join("home").join(rest)
        } else if let Some(rest) = spec.strip_prefix("X:") {
            w.store().join("xdg").join(rest)
        } else {
            w.root.join(spec.strip_prefix("R:").unwrap())
        };
        match body {
            Some(text) => {
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, text).unwrap();
            }
            None => fs::create_dir_all(path).unwrap(),
        }
    }
}

/// Commit `in.txt`, seed the run's files, let `prepare` add links, run `script`, and return the
/// proof with the input's blob id. The syscall probe is built so a script can name owner calls.
fn seeded_run(
    name: &str,
    entries: &[(&str, Option<&str>)],
    prepare: impl FnOnce(&Ws),
    script: &str,
) -> (Value, String) {
    let (w, oid) = committed_input(name);
    seed(&w, entries);
    prepare(&w);
    w.syscall_probe();
    let p = recorded(&w, script);
    w.clean();
    (p, oid)
}

/// Writes to unrelated paths do not block recording. The overlay conservatively drops blob ids
/// for any write under `.git`; the tracer retains them when Git does not read the written paths.
#[test]
fn writes_git_does_not_read_are_recorded() {
    let (w, oid) = committed_input("oid-unwatched-writes");
    seed(&w, &[("H:", None), ("X:git", None)]);
    let outside = std::env::temp_dir().join(format!("stoop-oid-outside-{}", std::process::id()));
    fs::create_dir_all(&outside).unwrap();
    let script = format!(
        "cat in.txt >/dev/null && printf x > '{}' && mkdir -p \"$HOME/.cache/tool\" && printf x > \"$HOME/.cache/tool/x\" && printf x > \"$HOME/.profile\" && printf x > \"$XDG_CONFIG_HOME/tool.conf\" && printf x > \"$XDG_CONFIG_HOME/git/ignore\" && printf x > .git/objects/stoop-object && printf x > .git/stoop-note && mkdir -p sibling && printf x > sibling/out",
        outside.join("file").display()
    );
    let p = recorded(&w, &script);
    if support::observer() == support::Observer::Overlay {
        assert_unknown_oid_basis(entry(&p, "inputs", "in.txt"));
    } else {
        assert_blob_oid(&p, "inputs", "in.txt", &oid);
    }
    fs::remove_dir_all(&outside).unwrap();
    w.clean();
}

/// Ownership, mode and special-file changes outside the repository keep every blob id, unless
/// they name a file Git reads (see the watched-source test below).
#[test]
fn outside_owner_mode_and_node_changes_keep_every_blob_id() {
    let (w, oid) = committed_input("oid-outside-metadata");
    w.syscall_probe();
    let outside = std::env::temp_dir().join(format!("stoop-oid-meta-{}", std::process::id()));
    fs::create_dir_all(outside.join("dir")).unwrap();
    fs::write(outside.join("owned"), "owned\n").unwrap();
    let script = format!(
        "cat in.txt >/dev/null && ./syscall-probe chown-same '{o}/owned' && ./syscall-probe fchown-same '{o}/owned' && chmod 700 '{o}/dir' && mkfifo '{o}/pipe'",
        o = outside.display()
    );
    let p = recorded(&w, &script);
    assert_blob_oid(&p, "inputs", "in.txt", &oid);
    fs::remove_dir_all(&outside).unwrap();
    w.clean();
}

/// Changes to a file Git reads for attributes or configuration drop every blob id in the run.
/// The change may be a write, a truncation, a rename, a replacement of a directory, a link, a
/// symbolic link or an owner change. Each case has a control run with the same setup and no
/// change, which must keep the blob id, so a decline cannot pass the test.
#[test]
fn changes_to_git_sources_drop_every_blob_id_in_the_run() {
    type Case<'a> = (&'a str, &'a [(&'a str, Option<&'a str>)], &'a str);
    let cases: &[Case] = &[
        ("home-config-create", &[("H:", None)], "printf '[core]\\n' >> \"$HOME/.gitconfig\""),
        ("home-config-append", &[("H:.gitconfig", Some("[user]\n"))], "printf 'x = 1\\n' >> \"$HOME/.gitconfig\""),
        ("home-config-truncate", &[("H:.gitconfig", Some("[user]\n"))], ": > \"$HOME/.gitconfig\""),
        ("home-config-chmod", &[("H:.gitconfig", Some("[user]\n"))], "chmod 600 \"$HOME/.gitconfig\""),
        ("home-config-unlink", &[("H:.gitconfig", Some("[user]\n"))], "rm \"$HOME/.gitconfig\""),
        ("home-config-renamed-away", &[("H:.gitconfig", Some("[user]\n"))], "mv \"$HOME/.gitconfig\" \"$HOME/.gitconfig.bak\""),
        ("home-config-replaced", &[("H:.gitconfig", Some("[user]\n")), ("H:elsewhere", Some("[x]\n"))], "mv \"$HOME/elsewhere\" \"$HOME/.gitconfig\""),
        ("xdg-config-append", &[("X:git/config", Some("[user]\n"))], "printf 'x = 1\\n' >> \"$XDG_CONFIG_HOME/git/config\""),
        ("xdg-attributes-create", &[("X:git", None)], "printf '* -text\\n' > \"$XDG_CONFIG_HOME/git/attributes\""),
        ("xdg-directory-replaced", &[("X:git/config", Some("[user]\n"))], "mv \"$XDG_CONFIG_HOME/git\" \"$XDG_CONFIG_HOME/git-old\" && mkdir \"$XDG_CONFIG_HOME/git\" && printf '[x]\\n' > \"$XDG_CONFIG_HOME/git/config\""),
        ("xdg-directory-symlinked", &[("X:git/config", Some("[user]\n")), ("H:", None)], "mv \"$XDG_CONFIG_HOME/git\" \"$HOME/moved\" && ln -s \"$HOME/moved\" \"$XDG_CONFIG_HOME/git\""),
        ("home-symlink-to-config", &[("H:.gitconfig", Some("[user]\n"))], "ln -s \"$HOME/.gitconfig\" \"$HOME/alias\""),
        ("write-through-new-symlink", &[("X:git/config", Some("[user]\n"))], "ln -s \"$XDG_CONFIG_HOME/git/config\" \"$HOME/alias\" && printf 'x = 1\\n' >> \"$HOME/alias\""),
        ("hard-link-to-config", &[("H:.gitconfig", Some("[user]\n"))], "ln \"$HOME/.gitconfig\" \"$HOME/alias\" && printf 'x = 1\\n' >> \"$HOME/alias\""),
        ("repo-info-attributes-created", &[], "printf '# x\\n' > .git/info/attributes"),
        ("repo-info-attributes-renamed", &[("R:.git/info/attributes", Some("# x\n"))], "./syscall-probe rename .git/info/attributes .git/info/attributes.old"),
        ("repo-config-appended", &[], "printf '\\n[x]\\n' >> .git/config"),
        ("repo-index-written", &[], "cp .git/index \"$HOME/index-backup\" && printf x >> .git/index && cp \"$HOME/index-backup\" .git/index"),
        ("repo-commondir-created", &[], "printf '..\\n' > .git/commondir && rm .git/commondir"),
        ("repo-config-worktree-created", &[], ": > .git/config.worktree"),
        ("chown-home-config", &[("H:.gitconfig", Some("[user]\n"))], "./syscall-probe chown-same \"$HOME/.gitconfig\""),
        ("fchown-home-config", &[("H:.gitconfig", Some("[user]\n"))], "./syscall-probe fchown-same \"$HOME/.gitconfig\""),
        ("fifo-at-xdg-attributes", &[("X:git", None)], "mkfifo \"$XDG_CONFIG_HOME/git/attributes\""),
        ("home-directory-chmod", &[("H:.gitconfig", Some("[user]\n"))], "chmod 701 \"$HOME\""),
        ("home-config-chown-coreutils", &[("H:.gitconfig", Some("[user]\n"))], "chown \"$(id -u)\" \"$HOME/.gitconfig\""),
        ("repo-directory-with-attributes-renamed", &[("R:sub/.gitattributes", Some("* -text\n")), ("R:sub/x.txt", Some("x\n"))], "mv sub sub2"),
    ];
    let mut failures = Vec::new();
    for (name, entries, script) in cases {
        let changed_script = format!("cat in.txt >/dev/null && {script}");
        let prepare = |w: &Ws| {
            if *name == "home-directory-chmod" {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(w.store().join("home"), fs::Permissions::from_mode(0o700))
                    .unwrap();
            }
        };
        let changed =
            std::panic::catch_unwind(|| seeded_run(name, entries, prepare, &changed_script));
        let changed_oid = match changed {
            Ok((proof, oid)) => {
                let expected_keep = support::observer() == support::Observer::Overlay
                    && matches!(
                        *name,
                        "home-symlink-to-config" | "repo-directory-with-attributes-renamed"
                    );
                let check = std::panic::catch_unwind(|| {
                    if expected_keep {
                        // Neither the unused alias nor the untracked directory changes a Git input.
                        assert_blob_oid(&proof, "inputs", "in.txt", &oid);
                    } else {
                        assert_unknown_oid_basis(entry(&proof, "inputs", "in.txt"));
                    }
                });
                if check.is_err() {
                    failures.push(format!("{name}: changed input OID mismatch"));
                }
                Some(oid)
            }
            Err(_) => {
                failures.push(format!("{name}: changed run failed"));
                None
            }
        };
        match std::panic::catch_unwind(|| {
            seeded_run(name, entries, prepare, "cat in.txt >/dev/null")
        }) {
            Ok((proof, oid)) => {
                if changed_oid.as_ref().is_some_and(|changed| changed != &oid) {
                    failures.push(format!("{name}: control OID changed"));
                }
                if std::panic::catch_unwind(|| assert_blob_oid(&proof, "inputs", "in.txt", &oid))
                    .is_err()
                {
                    failures.push(format!("{name}: control lost its OID"));
                }
            }
            Err(_) => failures.push(format!("{name}: control run failed")),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    if support::observer() == support::Observer::Overlay {
        let (zero_byte, zero_byte_oid) = seeded_run(
            "oid-index-open-without-write",
            &[],
            |_| {},
            "cat in.txt >/dev/null; : >> .git/index",
        );
        assert_blob_oid(&zero_byte, "inputs", "in.txt", &zero_byte_oid);

        let entries = [
            ("R:sub/.gitattributes", Some("* -text\n")),
            ("R:sub/x.txt", Some("x\n")),
        ];
        let prepare = |w: &Ws| w.commit_all();
        let (changed, oid) = seeded_run(
            "oid-tracked-sub",
            &entries,
            prepare,
            "cat in.txt sub/x.txt >/dev/null; mv sub sub2",
        );
        assert_unknown_oid_basis(entry(&changed, "inputs", "in.txt"));
        let (control, control_oid) = seeded_run(
            "oid-tracked-sub",
            &entries,
            prepare,
            "cat in.txt sub/x.txt >/dev/null",
        );
        assert_eq!(oid, control_oid);
        assert_blob_oid(&control, "inputs", "in.txt", &oid);
    }
}

/// A link into `.git` does not prevent recording, but writing Git's attributes drops blob ids.
#[test]
fn a_symlink_into_git_is_recorded_without_git_inputs() {
    let (w, _oid) = committed_input("oid-symlink-into-git");
    seed(&w, &[]);
    let p = recorded(
        &w,
        "cat in.txt >/dev/null && ln -s \"$PWD/.git/info\" \"$HOME/link\" && printf '# x\\n' >> \"$HOME/link/attributes\"",
    );
    assert!(
        !pairs(&p, "inputs")
            .iter()
            .any(|(path, _)| path == ".git" || path.starts_with(".git/")),
        "{p}"
    );
    #[cfg(target_os = "linux")]
    assert_unknown_oid_basis(entry(&p, "inputs", "in.txt"));
    w.clean();
}

/// A hard link made during the run to the worktree's `.gitattributes`, then written through its
/// outside name, changes what Git reads for attributes. No outside name is watched, and the file
/// is not a watched name, so the link itself must drop the run's blob ids. The same script without
/// the link keeps them.
#[test]
fn a_hard_link_to_the_worktree_attributes_file_drops_blob_ids() {
    let attributes = [("R:.gitattributes", Some("*.bin -text\n"))];
    if support::observer() == support::Observer::Overlay {
        let script = r#"cat in.txt >/dev/null; python3 -c 'import ctypes,errno,os; c=ctypes.CDLL(None,use_errno=True); dst=os.fsencode(os.environ["HOME"]+"/attrs"); r=c.link(b".gitattributes",dst); assert r == -1 and ctypes.get_errno() == errno.EXDEV, (r,ctypes.get_errno()); assert not os.path.exists(dst)'"#;
        let (proof, oid) = seeded_run("oid-link-attributes", &attributes, |_| {}, script);
        assert_blob_oid(&proof, "inputs", "in.txt", &oid);
        let (control, control_oid) = seeded_run(
            "oid-link-attributes",
            &attributes,
            |_| {},
            "cat in.txt >/dev/null",
        );
        assert_eq!(oid, control_oid);
        assert_blob_oid(&control, "inputs", "in.txt", &control_oid);
        return;
    }
    let (changed, _) = seeded_run(
        "oid-link-attributes",
        &attributes,
        |_| {},
        "cat in.txt >/dev/null && ln .gitattributes \"$HOME/attrs\" && printf '*.txt eol=crlf\\n' >> \"$HOME/attrs\"",
    );
    assert_unknown_oid_basis(entry(&changed, "inputs", "in.txt"));
    let (control, control_oid) = seeded_run(
        "oid-link-attributes",
        &attributes,
        |_| {},
        "cat in.txt >/dev/null",
    );
    assert_blob_oid(&control, "inputs", "in.txt", &control_oid);
}

/// `linkat` with AT_EMPTY_PATH names its source by descriptor. The tracer judges that descriptor as
/// it judges a named one, when the call is entered, so the run's blob ids drop whether or not the
/// kernel lets the link succeed.
#[test]
fn a_link_made_from_a_descriptor_for_the_worktree_attributes_drops_blob_ids() {
    let attributes = [("R:.gitattributes", Some("*.bin -text\n"))];
    if support::observer() == support::Observer::Overlay {
        let script = r#"cat in.txt >/dev/null; python3 -c 'import ctypes,errno,os; c=ctypes.CDLL(None,use_errno=True); f=os.open(".gitattributes",os.O_RDONLY); dst=os.fsencode(os.environ["HOME"]+"/attrs"); r=c.linkat(f,b"", -100,dst,4096); assert r == -1 and ctypes.get_errno() == errno.EXDEV, (r,ctypes.get_errno()); assert not os.path.exists(dst)'"#;
        let (proof, oid) = seeded_run("oid-link-fd-attributes", &attributes, |_| {}, script);
        assert_blob_oid(&proof, "inputs", "in.txt", &oid);
        let (control, control_oid) = seeded_run(
            "oid-link-fd-attributes",
            &attributes,
            |_| {},
            "cat in.txt >/dev/null; exec 3< .gitattributes; cat <&3 >/dev/null",
        );
        assert_eq!(oid, control_oid);
        assert_blob_oid(&control, "inputs", "in.txt", &control_oid);
        return;
    }
    let (changed, _) = seeded_run(
        "oid-link-fd-attributes",
        &attributes,
        |_| {},
        "cat in.txt >/dev/null; exec 3< .gitattributes; ./syscall-probe linkat-empty 3 \"$HOME/attrs\"; printf '*.txt eol=crlf\\n' >> \"$HOME/attrs\"",
    );
    assert_unknown_oid_basis(entry(&changed, "inputs", "in.txt"));
    let (control, control_oid) = seeded_run(
        "oid-link-fd-attributes",
        &attributes,
        |_| {},
        "cat in.txt >/dev/null; exec 3< .gitattributes; cat <&3 >/dev/null",
    );
    assert_blob_oid(&control, "inputs", "in.txt", &control_oid);
}

/// A descriptor the run inherits, open for writing on a watched file, drops every blob id in the
/// run. The same descriptor on an ordinary file outside the repository keeps them.
#[test]
fn inherited_descriptors_follow_the_watched_file_rule() {
    for (watched, expect_oid) in [(true, false), (false, true)] {
        let name = if watched {
            "oid-inherited-watched"
        } else {
            "oid-inherited-ordinary"
        };
        let (w, oid) = committed_input(name);
        seed(&w, &[("H:.gitconfig", Some("[user]\n"))]);
        let target = if watched {
            w.store().join("home/.gitconfig")
        } else {
            std::env::temp_dir().join(format!("stoop-oid-inherited-{}", std::process::id()))
        };
        let out = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&target)
            .unwrap();
        let mut command = support::stoop();
        clear_git_env(&mut command);
        let output = command
            .args([
                "run",
                "--root",
                w.root.to_str().unwrap(),
                "--key",
                "t",
                "--",
                "sh",
                "-c",
                "cat in.txt >/dev/null; echo x",
            ])
            .current_dir(&w.root)
            .env("STOOP_STORE", w.store())
            .env("HOME", w.store().join("home"))
            .env("XDG_CONFIG_HOME", w.store().join("xdg"))
            .env_remove("STOOP_FULL")
            .env_remove("STOOP_OFF")
            .env_remove("GITHUB_ACTIONS")
            .env_remove("RUNNER_TEMP")
            .env_remove("STOOP_SYNC")
            .stdout(out)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{err}");
        assert!(err.contains("stoop: recorded "), "{err}");
        let p = w.proof();
        if expect_oid {
            assert_blob_oid(&p, "inputs", "in.txt", &oid);
        } else {
            assert_unknown_oid_basis(entry(&p, "inputs", "in.txt"));
        }
        if !watched {
            fs::remove_file(&target).unwrap();
        }
        w.clean();
    }
}

/// A link made before the run still reaches the watched file it names. Writing through it drops
/// every blob id in the run, whether the link is a hard link or a symbolic one.
#[test]
fn writes_through_links_made_before_the_run_follow_the_target() {
    for symbolic in [false, true] {
        let name = if symbolic {
            "oid-preexisting-symlink"
        } else {
            "oid-preexisting-hardlink"
        };
        let entries = [("H:.gitconfig", Some("[user]\n"))];
        let link = move |w: &Ws| {
            let target = w.store().join("home/.gitconfig");
            let alias = w.store().join("alias");
            if symbolic {
                std::os::unix::fs::symlink(&target, &alias).unwrap();
            } else {
                fs::hard_link(&target, &alias).unwrap();
            }
        };
        let script = "cat in.txt >/dev/null; printf 'x = 1\\n' >> \"$HOME/../alias\"";
        let (changed, oid) = seeded_run(name, &entries, link, script);
        assert_unknown_oid_basis(entry(&changed, "inputs", "in.txt"));
        let (control, control_oid) = seeded_run(name, &entries, link, "cat in.txt >/dev/null");
        assert_eq!(oid, control_oid, "{name}");
        assert_blob_oid(&control, "inputs", "in.txt", &control_oid);
    }
}

/// A recorded prior keeps its blob id when the same run also writes outside the repository.
#[test]
fn priors_keep_their_blob_ids_beside_outside_writes() {
    let w = Ws::new("oid-prior-outside");
    w.write("config.txt", "old\n");
    w.init_git();
    w.commit_all();
    let oid = w.git(&["rev-parse", "HEAD:config.txt"]);
    let outside = std::env::temp_dir().join(format!("stoop-oid-prior-{}", std::process::id()));
    let script = format!(
        "printf 'new\\n' > config.txt && printf x > '{}'",
        outside.display()
    );
    let p = recorded(&w, &script);
    assert_blob_oid(&p, "priors", "config.txt", &oid);
    let _ = fs::remove_file(&outside);
    w.clean();
}

/// An unresolvable Git configuration that also prevents index listing must refuse a proof.
#[test]
fn an_unresolvable_git_source_refuses_recording_when_the_index_is_unreadable() {
    let (w, _oid) = committed_input("oid-unresolvable-source");
    let xdg = w.store().join("xdg");
    fs::create_dir_all(w.store()).unwrap();
    std::os::unix::fs::symlink(&xdg, &xdg).unwrap();
    let (code, stderr) = w.sh("cat in.txt >/dev/null");
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stderr.contains("not recorded: cannot list the Git index"),
        "{stderr}"
    );
    assert!(!w.store().join("proofs/t.json").exists(), "{stderr}");
    w.clean();
}

#[test]
fn sha256_repository_never_records_sha1_input_or_prior_oids() {
    let w = Ws::new("oid-sha256");
    w.git(&["init", "-q", "--object-format=sha256"]);
    w.write("prior.txt", "before\n");
    w.track(&["in.txt", "prior.txt"]);
    let p = recorded(&w, "cat in.txt >/dev/null; printf after > prior.txt");
    assert_unknown_oid_basis(entry(&p, "inputs", "in.txt"));
    assert_unknown_oid_basis(entry(&p, "priors", "prior.txt"));
    w.clean();
}

#[test]
fn git_root_records_untracked_special_files_as_absent() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::UnixListener;

    let w = Ws::new("oid-special-files");
    w.init_git();
    w.track(&["in.txt"]);
    let fifo = CString::new(w.root.join("fifo").as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let listener = UnixListener::bind(w.root.join("socket")).unwrap();
    let p = recorded(
        &w,
        "test -p fifo && test -S socket && cat in.txt >/dev/null",
    );
    let oid = w.git(&["hash-object", "--no-filters", "in.txt"]);
    assert_blob_oid(&p, "inputs", "in.txt", &oid);
    for path in ["fifo", "socket"] {
        let item = entry(&p, "inputs", path);
        assert_eq!(item["id"], "a", "{item}");
        assert_no_oid(item);
    }
    drop(listener);
    w.clean();
}

#[test]
#[ignore = "reads a sparse file larger than 2 GiB twice"]
fn sparse_input_over_two_gib_keeps_its_blob_oid() {
    let w = Ws::new("oid-over-two-gib");
    w.init_git();
    let len = (2u64 << 30) + 1;
    let file = fs::File::create(w.root.join("large-sparse")).unwrap();
    file.set_len(len).unwrap();
    drop(file);
    w.track(&["large-sparse"]);
    let p = recorded(&w, "head -c 1 large-sparse >/dev/null");
    let mut blake = blake3::Hasher::new();
    let zeros = vec![0; 1024 * 1024];
    for _ in 0..2048 {
        blake.update(&zeros);
    }
    blake.update(&[0]);
    let item = entry(&p, "inputs", "large-sparse");
    assert_eq!(
        item["id"].as_str(),
        Some(format!("f:{}", blake.finalize().to_hex()).as_str())
    );
    let oid = w.git(&["hash-object", "--no-filters", "large-sparse"]);
    assert_blob_oid(&p, "inputs", "large-sparse", &oid);
    w.clean();
}

#[test]
fn recorder_base_vs_head_timing_fixture() {
    use std::time::Instant;

    let Some(base) = std::env::var_os("STOOP_BENCH_BASE_BIN") else {
        eprintln!("base/head timing not run: STOOP_BENCH_BASE_BIN is unset");
        return;
    };
    let base = fs::canonicalize(base).expect("STOOP_BENCH_BASE_BIN must name the base binary");
    let previous = std::env::var_os("STOOP_BENCH_PREVIOUS_BIN")
        .map(|path| fs::canonicalize(path).expect("previous binary must exist"));
    let head = fs::canonicalize(env!("CARGO_BIN_EXE_stoop")).unwrap();
    let w = Ws::new("oid-base-head-timing");
    w.init_git();
    fs::write(w.root.join("payload.bin"), vec![b'x'; 16 * 1024 * 1024]).unwrap();
    fs::create_dir(w.root.join("small")).unwrap();
    for i in 0..128 {
        fs::write(w.root.join(format!("small/{i:04}.txt")), [b'x'; 1024]).unwrap();
    }
    w.commit_all();
    eprintln!(
        "stoop benchmark: same repository and runner, tracked files, fresh store per run, \
         3 alternating base/head pairs per workload; base={}; head={}",
        base.display(),
        head.display()
    );
    for (workload, script, expected_count, field) in [
        ("large-16MiB", "cat payload.bin >/dev/null", 1, "inputs"),
        (
            "small-128x1KiB",
            "cat small/*.txt >/dev/null",
            128,
            "inputs",
        ),
        (
            "overwrite-128",
            "for f in small/*.txt; do printf x > \"$f\"; done",
            128,
            "priors",
        ),
    ] {
        let comparison = if workload == "overwrite-128" {
            let Some(previous) = &previous else {
                eprintln!("overwrite timing not run: STOOP_BENCH_PREVIOUS_BIN is unset");
                continue;
            };
            previous
        } else {
            &base
        };
        eprintln!(
            "stoop benchmark: workload={workload} comparison={}",
            comparison.display()
        );
        for iteration in 0..3 {
            let binaries = if iteration % 2 == 0 {
                [("base", comparison), ("head", &head)]
            } else {
                [("head", &head), ("base", comparison)]
            };
            for (label, binary) in binaries {
                if workload == "overwrite-128" {
                    for i in 0..128 {
                        fs::write(w.root.join(format!("small/{i:04}.txt")), [b'x'; 1024]).unwrap();
                    }
                }
                let store = w
                    .root
                    .join(".git")
                    .join(format!("bench-{workload}-{iteration}-{label}"));
                let started = Instant::now();
                let mut command = support::command(binary);
                clear_git_env(&mut command);
                let out = command
                    .args([
                        "run",
                        "--root",
                        w.root.to_str().unwrap(),
                        "--key",
                        "bench",
                        "--",
                        "sh",
                        "-c",
                        script,
                    ])
                    .current_dir(&w.root)
                    .env("STOOP_STORE", &store)
                    .env("STOOP_DEBUG", "1")
                    .env_remove("STOOP_FULL")
                    .env("HOME", w.store().join("home"))
                    .env("XDG_CONFIG_HOME", w.store().join("xdg"))
                    .env_remove("GIT_CONFIG")
                    .env_remove("GIT_CONFIG_GLOBAL")
                    .env_remove("GIT_CONFIG_SYSTEM")
                    .env_remove("GIT_CONFIG_NOSYSTEM")
                    .env_remove("GIT_CONFIG_COUNT")
                    .env_remove("GIT_CONFIG_PARAMETERS")
                    .env_remove("GIT_ATTR_SOURCE")
                    .env_remove("GIT_DIR")
                    .env_remove("GIT_WORK_TREE")
                    .env_remove("GIT_INDEX_FILE")
                    .env_remove("GIT_COMMON_DIR")
                    .env_remove("GIT_OBJECT_DIRECTORY")
                    .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
                    .env_remove("STOOP_OFF")
                    .env_remove("GITHUB_ACTIONS")
                    .env_remove("RUNNER_TEMP")
                    .env_remove("STOOP_MATRIX")
                    .env_remove("STOOP_SYNC")
                    .env_remove("STOOP_SYNC_WRITE")
                    .env_remove("STOOP_ENV_SALT")
                    .output()
                    .unwrap();
                let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
                let stderr = String::from_utf8_lossy(&out.stderr);
                eprintln!(
                    "stoop benchmark: workload={workload} pair={} revision={label} \
                     process+command+trace+record={elapsed_ms:.3}ms\n{stderr}",
                    iteration + 1
                );
                assert!(out.status.success(), "{stderr}");
                assert!(stderr.contains("stoop: recorded "), "{stderr}");
                let file: Value = serde_json::from_slice(
                    &fs::read(store.join("proofs/bench.json")).expect("benchmark proof"),
                )
                .unwrap();
                let inputs = file["proofs"][0][field].as_array().unwrap();
                let count = inputs
                    .iter()
                    .filter(|item| {
                        let path = item["path"].as_str().unwrap();
                        if workload == "large-16MiB" {
                            path == "payload.bin"
                        } else {
                            path.starts_with("small/")
                        }
                    })
                    .count();
                assert_eq!(count, expected_count, "{workload}: {inputs:?}");
                if label == "head" {
                    for item in inputs.iter().filter(|item| {
                        let path = item["path"].as_str().unwrap();
                        path == "payload.bin" || path.starts_with("small/")
                    }) {
                        assert!(item["oid"].as_str().is_some(), "{item}");
                        assert!(item["oid_basis"].is_object(), "{item}");
                    }
                }
            }
        }
    }
    fs::remove_dir_all(&w.root).unwrap();
}

#[test]
fn sed_in_place_records_the_old_bytes_and_the_temp_file() {
    let w = Ws::new("sed");
    w.write("config.txt", "foo\n");
    let p = recorded(&w, "sed -i s/foo/bar/ config.txt");
    assert_eq!(
        prior(&p, "config.txt"),
        Some(format!("f:{}", hash(b"foo\n")))
    );
    assert!(reasons(&p).is_empty(), "{:?}", reasons(&p));
    let outputs = pairs(&p, "outputs");
    assert!(outputs.contains(&("config.txt".into(), format!("f:{}", hash(b"bar\n")))));
    // sed's temp file was created and renamed away: it is a removal that began absent.
    let temp: Vec<String> = removed(&p);
    assert_eq!(temp.len(), 1, "{temp:?}");
    assert_eq!(prior(&p, &temp[0]), Some("a".into()));
}

#[test]
fn mkdir_then_write_records_both_as_absent_before() {
    let w = Ws::new("mkdir");
    let p = recorded(&w, "mkdir build && echo ok > build/out");
    assert_eq!(prior(&p, "build"), Some("a".into()));
    assert_eq!(prior(&p, "build/out"), Some("a".into()));
    assert!(reasons(&p).is_empty(), "{:?}", reasons(&p));
}

#[test]
fn mkdir_p_on_a_tracked_directory_is_an_input_not_a_prior() {
    let w = Ws::new("mkdirp");
    w.write("src/lib.rs", "x");
    let p = recorded(&w, "mkdir -p src");
    assert_eq!(prior(&p, "src"), None);
    assert!(pairs(&p, "inputs").contains(&("src".into(), "d".into())));
}

#[test]
fn renaming_directories_is_unplannable() {
    let w = Ws::new("dirrename");
    w.write("x/f", "x");
    w.write("y/f", "y");
    let p = recorded(&w, "mv y yold && mv x y");
    assert!(
        has_reason(&p, "renamed the directory y to yold"),
        "{:?}",
        reasons(&p)
    );
}

#[test]
fn removing_a_tree_names_every_entry_it_removed() {
    let w = Ws::new("rmrf");
    w.write("d/a", "a");
    w.write("d/b", "b");
    let p = recorded(&w, "rm -rf d");
    for path in ["d/a", "d/b", "d"] {
        assert!(
            removed(&p).contains(&path.to_string()),
            "{path} in {:?}",
            removed(&p)
        );
        assert!(prior(&p, path).is_some(), "prior for {path}");
    }
    assert_eq!(prior(&p, "d"), Some("d".into()));
}

#[test]
fn rmdir_of_a_non_empty_directory_is_unplannable() {
    let w = Ws::new("rmdir");
    w.write("d/keep", "k");
    let p = recorded(&w, "rmdir d || true");
    assert!(
        has_reason(&p, "removed the non-empty directory d"),
        "{:?}",
        reasons(&p)
    );
}

#[test]
fn writing_through_a_symlink_is_unplannable() {
    let w = Ws::new("symlink");
    w.write("t.txt", "t");
    let p = recorded(&w, "ln -s t.txt l && echo x > l");
    assert_symlink_write(&p, "l", "t.txt", b"x\n");
}

#[test]
fn a_file_over_eight_mebibytes_is_too_large_to_record() {
    let w = Ws::new("big");
    let big = fs::File::create(w.root.join("big")).unwrap();
    big.set_len(9 << 20).unwrap();
    drop(big);
    let p = recorded(&w, "cat big >/dev/null && echo x >> big");
    if support::observer() == support::Observer::Overlay {
        assert!(!has_reason(&p, "too large"), "{:?}", reasons(&p));
        assert!(prior(&p, "big").unwrap().starts_with("f:"));
    } else {
        assert!(has_reason(&p, "too large"), "{:?}", reasons(&p));
    }
}

#[test]
fn the_run_budget_for_prior_content_is_enforced() {
    let w = Ws::new("budget");
    let mut script = String::from("for i in $(seq 40); do echo x >> f$i; done");
    for i in 1..=40 {
        let f = fs::File::create(w.root.join(format!("f{i}"))).unwrap();
        f.set_len(7 << 20).unwrap();
    }
    script.push_str(" ; true");
    let p = recorded(&w, &script);
    if support::observer() == support::Observer::Overlay {
        assert!(!has_reason(&p, "too large"), "{:?}", reasons(&p));
        let large = Ws::new("overlay-budget");
        let f = fs::File::create(large.root.join("big")).unwrap();
        f.set_len((1 << 30) + 1).unwrap();
        drop(f);
        let (status, stderr) = large.sh("echo x >> big");
        assert_eq!(status, 0, "{stderr}");
        assert!(
            stderr.contains("overlay recorder prior hashing limit exceeded"),
            "{stderr}"
        );
        assert!(!large.store().join("proofs/t.json").exists(), "{stderr}");
        large.clean();
    } else {
        assert!(has_reason(&p, "too large"), "{:?}", reasons(&p));
    }
}

#[test]
fn writes_under_an_ignored_directory_cost_nothing() {
    let w = Ws::new("ignored");
    w.write(".stoopignore", "target\n");
    let p = recorded(
        &w,
        "mkdir -p target/a && echo x > target/a/f && mv target/a target/b",
    );
    assert!(pairs(&p, "priors")
        .iter()
        .all(|(k, _)| !k.starts_with("target")));
    assert!(reasons(&p).is_empty(), "{:?}", reasons(&p));
}

#[test]
fn a_read_through_an_outside_alias_is_recorded_under_the_in_repo_key() {
    let w = Ws::new("alias");
    let alias = std::env::temp_dir().join(format!("stoop-record-alias-{}", std::process::id()));
    let _ = fs::remove_file(&alias);
    std::os::unix::fs::symlink(w.root.join("in.txt"), &alias).unwrap();
    let p = recorded(&w, &format!("cat {}", alias.display()));
    let _ = fs::remove_file(&alias);
    assert!(
        pairs(&p, "inputs").contains(&("in.txt".into(), format!("f:{}", hash(b"one")))),
        "{:?}",
        pairs(&p, "inputs")
    );
}

#[test]
fn chmod_plus_x_is_an_output_with_an_executable_id() {
    let w = Ws::new("chmod");
    w.write("s.sh", "echo hi\n");
    let p = recorded(&w, "chmod +x s.sh");
    assert!(
        pairs(&p, "outputs").contains(&("s.sh".into(), format!("x:{}", hash(b"echo hi\n")))),
        "{:?}",
        pairs(&p, "outputs")
    );
    // A mode change keeps the bytes, so the prior records them, not just the mode.
    assert_eq!(prior(&p, "s.sh"), Some(format!("f:{}", hash(b"echo hi\n"))));
    assert!(reasons(&p).is_empty(), "{:?}", reasons(&p));
}

#[test]
fn a_read_only_step_has_empty_priors_and_no_reason() {
    let w = Ws::new("readonly");
    let p = recorded(&w, "cat in.txt > /dev/null");
    assert_eq!(p["priors"].as_array().map(Vec::len), Some(0));
    assert!(reasons(&p).is_empty());
    assert!(removed(&p).is_empty());
}

#[test]
fn a_failed_create_records_the_missing_parent() {
    let w = Ws::new("failed");
    let p = recorded(&w, "echo x > nodir/file || true");
    if support::observer() == support::Observer::Overlay {
        assert!(
            pairs(&p, "inputs").contains(&("nodir".into(), "a".into())),
            "{p}"
        );
        assert!(pairs(&p, "priors").is_empty(), "{p}");
    } else {
        assert_eq!(prior(&p, "nodir"), Some("a".into()));
        assert_eq!(prior(&p, "nodir/file"), Some("a".into()));
    }
}

#[test]
fn a_failed_create_under_a_file_records_the_file() {
    let w = Ws::new("notdir");
    let p = recorded(&w, "echo x > in.txt/x || true");
    if support::observer() == support::Observer::Overlay {
        assert!(
            pairs(&p, "inputs").contains(&("in.txt".into(), format!("f:{}", hash(b"one")))),
            "{p}"
        );
        assert!(pairs(&p, "priors").is_empty(), "{p}");
    } else {
        assert_eq!(prior(&p, "in.txt"), Some(format!("f:{}", hash(b"one"))));
        assert_eq!(prior(&p, "in.txt/x"), Some("a".into()));
    }
}

#[test]
fn non_utf8_repository_access_never_records_a_proof() {
    use std::os::unix::ffi::OsStringExt;
    let w = Ws::new("nonutf8");
    let invalid = w
        .root
        .join(std::ffi::OsString::from_vec(b"bad\xffname".to_vec()));
    fs::write(&invalid, b"one").unwrap();
    for script in [
        "cat \"$(printf 'bad\\377name')\" >/dev/null",
        "printf x > \"$(printf 'bad\\377name')\"",
        "ls \"$(printf 'bad\\377name')\" >/dev/null",
    ] {
        let (code, err) = w.sh(script);
        assert_eq!(code, 0, "{err}");
        assert!(
            err.contains("not recorded") && err.contains("not valid UTF-8"),
            "{err}"
        );
        assert!(!w.store().join("proofs/t.json").exists(), "{err}");
    }
}

#[test]
fn an_append_keeps_the_old_bytes_so_the_prior_records_them() {
    let w = Ws::new("append");
    w.write("config.txt", "foo\n");
    let p = recorded(&w, "echo y >> config.txt");
    assert_eq!(
        prior(&p, "config.txt"),
        Some(format!("f:{}", hash(b"foo\n")))
    );
}

#[test]
fn a_truncating_write_records_the_old_content() {
    let w = Ws::new("truncate");
    w.write("config.txt", "foo\n");
    let p = recorded(&w, "echo y > config.txt");
    assert_eq!(
        prior(&p, "config.txt"),
        Some(format!("f:{}", hash(b"foo\n")))
    );
}

#[test]
fn a_truncated_executable_records_its_content_and_mode() {
    use std::os::unix::fs::PermissionsExt;
    let w = Ws::new("truncexec");
    w.write("run.sh", "echo hi\n");
    fs::set_permissions(w.root.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    let p = recorded(&w, "echo y > run.sh");
    assert_eq!(
        prior(&p, "run.sh"),
        Some(format!("x:{}", hash(b"echo hi\n")))
    );
    let outputs = pairs(&p, "outputs");
    assert!(
        outputs.contains(&("run.sh".into(), format!("x:{}", hash(b"y\n")))),
        "{outputs:?}"
    );
}

#[test]
fn a_write_through_a_symlinked_directory_is_recorded_under_the_real_key() {
    let w = Ws::new("symdir");
    w.write("sub/keep", "k");
    let p = recorded(&w, "ln -s sub d && echo x > d/f");
    assert_symlink_write(&p, "d", "sub/f", b"x\n");
    assert!(
        pairs(&p, "outputs").iter().any(|(k, _)| k == "sub/f"),
        "{:?}",
        pairs(&p, "outputs")
    );
}

#[test]
fn a_read_through_an_outside_directory_alias_is_recorded_under_the_in_repo_key() {
    let w = Ws::new("diralias");
    w.write("sub/f", "inside");
    let alias = std::env::temp_dir().join(format!("stoop-record-dir-{}", std::process::id()));
    let _ = fs::remove_file(&alias);
    std::os::unix::fs::symlink(w.root.join("sub"), &alias).unwrap();
    let p = recorded(&w, &format!("cat {}/f", alias.display()));
    let _ = fs::remove_file(&alias);
    assert!(
        pairs(&p, "inputs").contains(&("sub/f".into(), format!("f:{}", hash(b"inside")))),
        "{:?}",
        pairs(&p, "inputs")
    );
}

#[test]
fn a_read_through_an_alias_of_a_written_path_is_unplannable() {
    let w = Ws::new("aliaswritten");
    let alias = std::env::temp_dir().join(format!("stoop-record-written-{}", std::process::id()));
    let _ = fs::remove_file(&alias);
    std::os::unix::fs::symlink(w.root.join("in.txt"), &alias).unwrap();
    if support::observer() == support::Observer::Overlay {
        let driver = format!("echo y > in.txt && cat {}\n", alias.display());
        w.write("driver.sh", &driver);
        let p = recorded(&w, "sh driver.sh");
        assert!(
            pairs(&p, "outputs").contains(&("in.txt".into(), format!("f:{}", hash(b"y\n")))),
            "{p}"
        );
        assert!(
            !pairs(&p, "inputs")
                .iter()
                .any(|(key, _)| key == "in.txt" || key == alias.to_str().unwrap()),
            "{p}"
        );
        let (_, second) = w.sh("sh driver.sh");
        assert!(second.contains("stoop: skip"), "{second}");
        w.write("driver.sh", &format!("{driver}# changed\n"));
        let (_, changed) = w.sh("sh driver.sh");
        assert!(
            !changed.contains("stoop: skip") && changed.contains("driver.sh changed"),
            "{changed}"
        );
    } else {
        let p = recorded(&w, &format!("echo y > in.txt && cat {}", alias.display()));
        assert!(has_reason(&p, "and also wrote it"), "{:?}", reasons(&p));
    }
    let _ = fs::remove_file(&alias);
}

#[test]
fn a_cached_parent_is_not_reused_after_a_symlink_replaces_it() {
    let w = Ws::new("cache");
    w.write("sub/keep", "k");
    let p = recorded(
        &w,
        "mkdir d && echo a > d/f && rm -r d && ln -s sub d && echo b > d/g",
    );
    assert_symlink_write(&p, "d", "sub/g", b"b\n");
    assert!(
        pairs(&p, "outputs").iter().any(|(k, _)| k == "sub/g"),
        "{:?}",
        pairs(&p, "outputs")
    );
}

#[test]
fn a_write_through_a_link_wholly_outside_the_repository_records_nothing() {
    let w = Ws::new("outsidelink");
    let pid = std::process::id();
    let target = std::env::temp_dir().join(format!("stoop-record-out-target-{pid}"));
    let alias = std::env::temp_dir().join(format!("stoop-record-out-{pid}"));
    fs::write(&target, "t").unwrap();
    let _ = fs::remove_file(&alias);
    std::os::unix::fs::symlink(&target, &alias).unwrap();
    let p = recorded(
        &w,
        &format!("echo x > {} && echo y > /dev/stdout", alias.display()),
    );
    let _ = fs::remove_file(&alias);
    let _ = fs::remove_file(&target);
    assert!(reasons(&p).is_empty(), "{:?}", reasons(&p));
    assert!(
        pairs(&p, "outputs").is_empty(),
        "{:?}",
        pairs(&p, "outputs")
    );
}

#[test]
fn a_write_through_a_dangling_link_in_the_repository_is_unplannable() {
    let w = Ws::new("dangling");
    let p = recorded(&w, "ln -s nowhere d && echo x > d");
    assert_symlink_write(&p, "d", "nowhere", b"x\n");
}

#[test]
fn reading_a_link_after_writing_through_it_keeps_the_link_as_an_input() {
    let w = Ws::new("linkread");
    w.write("t.txt", "t");
    std::os::unix::fs::symlink(w.root.join("t.txt"), w.root.join("l")).unwrap();
    let p = recorded(&w, "echo x > l && cat l > /dev/null");
    assert!(
        pairs(&p, "inputs")
            .contains(&("l".into(), format!("l:{}", w.root.join("t.txt").display()))),
        "{:?}",
        pairs(&p, "inputs")
    );
}

#[test]
fn writing_through_symlink_then_dotdot_is_unplannable() {
    let w = Ws::new("linkdotdot");
    w.write("sub/inner/keep", "k");
    std::os::unix::fs::symlink("sub/inner", w.root.join("link")).unwrap();
    let p = recorded(&w, "echo ok > link/../out");
    assert_symlink_write(&p, "link", "sub/out", b"ok\n");
    assert!(pairs(&p, "outputs").iter().any(|(key, _)| key == "sub/out"));
}

#[test]
fn outside_alias_through_in_repo_symlink_is_unplannable() {
    let w = Ws::new("aliassymlink");
    w.write("sub/keep", "k");
    std::os::unix::fs::symlink("sub", w.root.join("link")).unwrap();
    let alias = std::env::temp_dir().join(format!("stoop-record-aliasdir-{}", std::process::id()));
    let _ = fs::remove_file(&alias);
    std::os::unix::fs::symlink(w.root.join("link"), &alias).unwrap();
    let p = recorded(&w, &format!("echo ok > {}/out", alias.display()));
    let _ = fs::remove_file(alias);
    assert_symlink_write(&p, "link", "sub/out", b"ok\n");
}

#[test]
fn reading_through_symlink_then_dotdot_records_physical_path() {
    let w = Ws::new("readdotdot");
    w.write("sub/inner/keep", "k");
    w.write("sub/f", "content");
    std::os::unix::fs::symlink("sub/inner", w.root.join("link")).unwrap();
    let p = recorded(&w, "cat link/../f >/dev/null");
    assert!(pairs(&p, "inputs").contains(&("sub/f".into(), format!("f:{}", hash(b"content")))));
    assert!(
        pairs(&p, "inputs").contains(&("link".into(), "l:sub/inner".into())),
        "{:?}",
        pairs(&p, "inputs")
    );
}

#[test]
fn proc_alias_read_then_truncate_records_old_content() {
    let w = Ws::new("procread");
    w.write("config.txt", "old content");
    let p = recorded(
        &w,
        "cat /proc/self/cwd/config.txt >/dev/null; echo new > config.txt",
    );
    assert_eq!(
        prior(&p, "config.txt"),
        Some(format!("f:{}", hash(b"old content")))
    );
}

#[test]
fn outside_alias_read_then_truncate_records_old_content() {
    let w = Ws::new("outside-before-write");
    w.write("config.txt", "old content");
    let alias = std::env::temp_dir().join(format!("stoop-old-config-{}", std::process::id()));
    let _ = fs::remove_file(&alias);
    std::os::unix::fs::symlink(w.root.join("config.txt"), &alias).unwrap();
    let p = recorded(
        &w,
        &format!("cat {} >/dev/null; echo new > config.txt", alias.display()),
    );
    let _ = fs::remove_file(alias);
    assert_eq!(
        prior(&p, "config.txt"),
        Some(format!("f:{}", hash(b"old content")))
    );
}

#[test]
fn inherited_stdin_read_then_truncate_records_old_content() {
    let w = Ws::new("inherited-stdin");
    w.write("config.txt", "old content");
    let input = fs::File::open(w.root.join("config.txt")).unwrap();
    let out = support::stoop()
        .args([
            "run",
            "--root",
            ".",
            "--key",
            "t",
            "--",
            "sh",
            "-c",
            "cat >/dev/null; echo new > config.txt",
        ])
        .current_dir(&w.root)
        .env("STOOP_STORE", w.store())
        .env_remove("STOOP_FULL")
        .env_remove("STOOP_OFF")
        .env_remove("GITHUB_ACTIONS")
        .env_remove("STOOP_SYNC")
        .stdin(input)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    if support::observer() == support::Observer::Overlay {
        // The overlay cannot serve a file the command already holds open, so it runs the command
        // without a proof and names the descriptor.
        assert!(
            stderr.contains(
                "stoop: not traced (descriptor 0 is a file inside the checkout that was opened before the run: "
            ) && stderr.contains("running without a proof"),
            "{stderr}"
        );
        assert_eq!(
            fs::read_to_string(w.root.join("config.txt")).unwrap(),
            "new\n"
        );
        assert!(
            !w.store().join("proofs").join("t.json").exists(),
            "{stderr}"
        );
        return;
    }
    assert_eq!(
        prior(&w.proof(), "config.txt"),
        Some(format!("f:{}", hash(b"old content")))
    );
}

#[test]
fn bind_mount_alias_of_unwritten_repo_file_is_a_documented_residual() {
    let w = Ws::new("bind-residual");
    w.write("config.txt", "old");
    let alias = std::env::temp_dir().join(format!("stoop-bind-{}", std::process::id()));
    fs::create_dir_all(&alias).unwrap();
    let mounted = Command::new("mount")
        .args(["--bind", w.root.to_str().unwrap(), alias.to_str().unwrap()])
        .output();
    if !mounted.is_ok_and(|o| o.status.success()) {
        let _ = fs::remove_dir(&alias);
        return;
    }
    let script = format!("cat {}/config.txt >/dev/null", alias.display());
    let first = w.sh(&script);
    w.write("config.txt", "new");
    let second = w.sh(&script);
    let unmounted = Command::new("umount").arg(&alias).status().unwrap();
    let _ = fs::remove_dir(&alias);
    assert!(unmounted.success());
    assert_eq!(first.0, 0, "{}", first.1);
    assert!(
        second.1.contains("stoop: skip"),
        "documented bind alias blind spot changed: {}",
        second.1
    );
}

#[test]
fn proof_stores_effective_ignore_patterns() {
    let w = Ws::new("ignore-patterns");
    w.write(".stoopignore", "# ignored comment\nbuild/\n*.log\n");
    let p = recorded(&w, "cat in.txt >/dev/null");
    let patterns: Vec<&str> = p["ignore"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap())
        .collect();
    assert!(patterns.contains(&"build"));
    assert!(patterns.contains(&"*.log"));
    assert!(patterns.contains(&"/tmp"));
    assert!(!patterns.contains(&"# ignored comment"));
}

#[test]
fn anonymous_tmpfile_without_link_records_without_writing_directory() {
    let w = Ws::new("tmpfile-unlinked");
    w.syscall_probe();
    fs::create_dir(w.root.join("tmpdir")).unwrap();
    if support::observer() == support::Observer::Overlay {
        let p = recorded(
            &w,
            r#"python3 -c 'import ctypes,errno,os; c=ctypes.CDLL(None,use_errno=True); fd=c.open(b"tmpdir",os.O_TMPFILE|os.O_WRONLY,0o600); assert fd == -1 and ctypes.get_errno() == errno.EOPNOTSUPP, (fd,ctypes.get_errno())'"#,
        );
        assert!(pairs(&p, "priors").is_empty(), "{p}");
        assert!(pairs(&p, "outputs").is_empty(), "{p}");
        assert!(reasons(&p).is_empty(), "{p}");
        return;
    }
    let p = recorded(&w, "./syscall-probe tmp tmpdir");
    assert!(pairs(&p, "priors").is_empty(), "{:?}", pairs(&p, "priors"));
    assert!(reasons(&p).is_empty(), "{:?}", reasons(&p));
}

#[test]
fn anonymous_tmpfile_linked_by_descriptor_records_the_new_name() {
    let w = Ws::new("tmpfile-empty-linked");
    w.syscall_probe();
    fs::create_dir(w.root.join("tmpdir")).unwrap();
    if support::observer() == support::Observer::Overlay {
        let p = recorded(
            &w,
            r#"python3 -c 'import ctypes,errno,os; c=ctypes.CDLL(None,use_errno=True); fd=c.open(b"tmpdir",os.O_TMPFILE|os.O_WRONLY,0o600); assert fd == -1 and ctypes.get_errno() == errno.EOPNOTSUPP, (fd,ctypes.get_errno())'"#,
        );
        assert!(pairs(&p, "outputs").is_empty(), "{p}");
        assert!(!w.root.join("tmpdir/output").exists());
        assert!(reasons(&p).is_empty(), "{p}");
        w.clean();
        return;
    }
    let p = recorded(&w, "./syscall-probe tmp-empty tmpdir tmpdir/output");
    assert_eq!(fs::read(w.root.join("tmpdir/output")).unwrap(), b"x");
    assert_eq!(prior(&p, "tmpdir/output"), Some("a".into()));
    assert!(
        pairs(&p, "outputs").contains(&("tmpdir/output".into(), format!("f:{}", hash(b"x")))),
        "{}",
        p["outputs"]
    );
    w.clean();
}

#[test]
#[ignore = "removed in Z1"]
fn anonymous_tmpfile_linked_through_proc_fd_refuses_recording() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("tmpfile-linked");
    w.syscall_probe();
    let (code, err) = w.sh("./syscall-probe tmp . output");
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("not recorded") && err.contains("descriptor alias"),
        "{err}"
    );
    assert!(!w.store().join("proofs/t.json").exists());
}

#[test]
fn rename_exchange_captures_both_original_files() {
    let w = Ws::new("rename-exchange");
    w.syscall_probe();
    w.write("a", "aaa");
    w.write("b", "bbb");
    let (status, stderr) = w.sh("./syscall-probe exchange a b");
    if support::observer() == support::Observer::Overlay
        && std::env::var("STOOP_OVERLAY_TIERS").as_deref() == Ok("nfs-sudo")
    {
        assert_eq!(status, 1, "{stderr}");
        assert!(
            stderr.contains(&format!("rename-exchange errno={}", libc::EINVAL))
                || stderr.contains(&format!("rename-exchange errno={}", libc::EOPNOTSUPP)),
            "{stderr}"
        );
        assert_eq!(fs::read(w.root.join("a")).unwrap(), b"aaa");
        assert_eq!(fs::read(w.root.join("b")).unwrap(), b"bbb");
        return;
    }
    assert_eq!(status, 0, "{stderr}");
    assert!(stderr.contains("stoop: recorded"), "{stderr}");
    let p = w.proof();
    assert_eq!(prior(&p, "a"), Some(format!("f:{}", hash(b"aaa"))));
    assert_eq!(prior(&p, "b"), Some(format!("f:{}", hash(b"bbb"))));
    assert!(pairs(&p, "outputs").contains(&("a".into(), format!("f:{}", hash(b"bbb")))));
    assert!(pairs(&p, "outputs").contains(&("b".into(), format!("f:{}", hash(b"aaa")))));
}

#[test]
fn rename_source_prior_contains_its_original_bytes() {
    let w = Ws::new("rename-source");
    w.syscall_probe();
    w.write("a", "old");
    let p = recorded(&w, "./syscall-probe rename a b");
    assert_eq!(prior(&p, "a"), Some(format!("f:{}", hash(b"old"))));
    assert_eq!(prior(&p, "b"), Some("a".into()));
}

#[test]
fn creat_and_nonzero_truncate_record_original_bytes() {
    for operation in ["creat", "truncate"] {
        let w = Ws::new(operation);
        w.syscall_probe();
        w.write("f", "original");
        let p = recorded(&w, &format!("./syscall-probe {operation} f"));
        assert_eq!(prior(&p, "f"), Some(format!("f:{}", hash(b"original"))));
    }
}

#[test]
fn fchmodat2_and_fchmod_record_mode_changes_and_original_bytes() {
    for operation in ["fchmodat2", "fchmod"] {
        let w = Ws::new(operation);
        w.syscall_probe();
        w.write("f", "original");
        let p = recorded(&w, &format!("./syscall-probe {operation} f"));
        assert_eq!(prior(&p, "f"), Some(format!("f:{}", hash(b"original"))));
        assert!(pairs(&p, "outputs").contains(&("f".into(), format!("x:{}", hash(b"original")))));
    }
}

#[test]
#[ignore = "removed in Z1"]
fn accesses_through_deleted_directory_fd_refuse_recording() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("deleted-fd");
    w.syscall_probe();
    fs::create_dir(w.root.join("d")).unwrap();
    let (code, err) = w.sh("./syscall-probe deleted-dirfd d");
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("not recorded") && err.contains("deleted directory"),
        "{err}"
    );
    assert!(!w.store().join("proofs/t.json").exists());
}

#[test]
fn exchanging_a_file_with_a_directory_is_unplannable() {
    let w = Ws::new("exchange-directory");
    w.syscall_probe();
    w.write("a", "file");
    w.write("d/child", "entry");
    let (status, stderr) = w.sh("./syscall-probe exchange a d");
    if support::observer() == support::Observer::Overlay
        && std::env::var("STOOP_OVERLAY_TIERS").as_deref() == Ok("nfs-sudo")
    {
        assert_eq!(status, 1, "{stderr}");
        assert!(
            stderr.contains(&format!("rename-exchange errno={}", libc::EINVAL))
                || stderr.contains(&format!("rename-exchange errno={}", libc::EOPNOTSUPP)),
            "{stderr}"
        );
        assert_eq!(fs::read(w.root.join("a")).unwrap(), b"file");
        assert_eq!(fs::read(w.root.join("d/child")).unwrap(), b"entry");
        return;
    }
    assert_eq!(status, 0, "{stderr}");
    assert!(stderr.contains("stoop: recorded"), "{stderr}");
    let p = w.proof();
    assert!(has_reason(&p, "renamed the directory"), "{:?}", reasons(&p));
}

/// Explicitly regenerate the committed real-recorder planner fixtures on Linux.
#[test]
#[ignore]
fn regenerate_planner_recorder_fixtures() {
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::env::var("STOOP_REGENERATE_RECORDER_FIXTURES").as_deref(),
        Ok("1")
    );
    let out = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/recorder");
    fs::create_dir_all(&out).unwrap();
    for case in [
        "sed", "mkdir", "rename", "eol", "chmod", "parent", "failed", "symlink", "proc", "app",
    ] {
        let w = Ws::new(&format!("fixture-{case}"));
        let script = match case {
            "sed" => {
                w.write("config.txt", "foo\n");
                "sed -i s/foo/bar/ config.txt"
            }
            "mkdir" => {
                w.write("src/keep", "keep");
                "mkdir -p src"
            }
            "rename" => {
                w.write("d/file", "keep");
                "mv d moved"
            }
            "eol" => "cat in.txt >/dev/null",
            "chmod" => {
                w.write("s.sh", "echo hi\n");
                fs::set_permissions(w.root.join("s.sh"), fs::Permissions::from_mode(0o755))
                    .unwrap();
                "chmod -x s.sh"
            }
            "parent" => {
                w.write("build/.keep", "keep");
                "echo data > build/out"
            }
            "failed" => "echo x > missing/file || true",
            "symlink" => {
                w.write("sub/inner/keep", "keep");
                std::os::unix::fs::symlink("sub/inner", w.root.join("link")).unwrap();
                "echo x > link/../out"
            }
            "proc" => {
                w.write("config.txt", "old content");
                "cat /proc/self/cwd/config.txt >/dev/null; echo new > config.txt"
            }
            "app" => {
                w.write("app/build.sh", "#!/bin/sh\ncat input.txt >/dev/null\n");
                w.write("app/input.txt", "app input");
                fs::set_permissions(
                    w.root.join("app/build.sh"),
                    fs::Permissions::from_mode(0o755),
                )
                .unwrap();
                "./build.sh"
            }
            _ => unreachable!(),
        };
        if case == "app" {
            let (status, err) = w.sh_in(script, &w.root.join("app"));
            assert_eq!(status, 0, "{err}");
            assert!(err.contains("stoop: recorded"), "{err}");
        } else {
            let _ = recorded(&w, script);
        }
        let fixture = out.join(case);
        fs::create_dir_all(&fixture).unwrap();
        fs::copy(w.store().join("proofs/t.json"), fixture.join("proof.json")).unwrap();
    }
}

#[test]
fn invalidating_an_outside_alias_parent_prevents_stale_physical_keys() {
    let w = Ws::new("outside-cache");
    w.write("other/keep", "k");
    let alias = std::env::temp_dir().join(format!("stoop-cache-alias-{}", std::process::id()));
    let _ = fs::remove_file(&alias);
    std::os::unix::fs::symlink(&w.root, &alias).unwrap();
    let path = alias.display();
    let script = format!("mkdir {path}/d; echo a > {path}/d/f; rm -r {path}/d; ln -s other {path}/d; echo b > {path}/d/g");
    let p = recorded(&w, &script);
    let _ = fs::remove_file(alias);
    assert!(
        pairs(&p, "outputs").iter().any(|(key, _)| key == "other/g"),
        "{:?}",
        pairs(&p, "outputs")
    );
}

#[test]
fn unlinkat_removedir_of_nonempty_directory_is_unplannable() {
    let w = Ws::new("unlinkat-rmdir");
    w.syscall_probe();
    w.write("d/keep", "k");
    let p = recorded(&w, "./syscall-probe unlinkat-rmdir d");
    assert!(
        has_reason(&p, "removed the non-empty directory d"),
        "{:?}",
        reasons(&p)
    );
}

#[test]
fn reading_written_file_through_outside_directory_alias_is_unplannable() {
    let w = Ws::new("dir-alias-written");
    let alias = std::env::temp_dir().join(format!("stoop-written-dir-{}", std::process::id()));
    let _ = fs::remove_file(&alias);
    std::os::unix::fs::symlink(&w.root, &alias).unwrap();
    let script = format!(
        "cat {}/in.txt >/dev/null; echo new > in.txt",
        alias.display()
    );
    let p = recorded(&w, &script);
    if support::observer() == support::Observer::Overlay {
        assert!(
            pairs(&p, "inputs").contains(&("in.txt".into(), format!("f:{}", hash(b"one")))),
            "{p}"
        );
        assert!(
            !pairs(&p, "inputs")
                .iter()
                .any(|(key, _)| key == &format!("{}/in.txt", alias.display())),
            "{p}"
        );
        assert!(
            pairs(&p, "outputs").contains(&("in.txt".into(), format!("f:{}", hash(b"new\n")))),
            "{p}"
        );
        let (_, changed) = w.sh(&script);
        assert!(
            !changed.contains("stoop: skip") && changed.contains("input in.txt changed"),
            "{changed}"
        );
        w.write("in.txt", "one");
        let (_, restored) = w.sh(&script);
        assert!(
            !restored.contains("stoop: skip") && restored.contains("output in.txt changed"),
            "{restored}"
        );
    } else {
        assert!(has_reason(&p, "and also wrote it"), "{:?}", reasons(&p));
    }
    let _ = fs::remove_file(alias);
}

#[test]
fn replacing_an_ignored_directory_invalidates_cached_parents() {
    let w = Ws::new("ignored-cache-replace");
    w.write(".stoopignore", "build/\n");
    w.write("src/out", "original");
    fs::create_dir_all(w.root.join("build/x")).unwrap();
    let p = recorded(
        &w,
        "echo a > build/x/f; rm -r build/x; ln -s ../src build/x; echo y > build/x/out",
    );
    assert!(
        pairs(&p, "outputs").iter().any(|(key, _)| key == "src/out"),
        "{:?}",
        pairs(&p, "outputs")
    );
    assert_symlink_write(&p, "build/x", "src/out", b"y\n");
}

#[test]
fn replacing_an_outside_alias_invalidates_cached_parents() {
    let w = Ws::new("outside-alias-replace");
    w.write("sub/keep", "k");
    let alias = std::env::temp_dir().join(format!("stoop-retarget-alias-{}", std::process::id()));
    let _ = fs::remove_file(&alias);
    std::os::unix::fs::symlink(&w.root, &alias).unwrap();
    let script = format!(
        "echo a > {0}/f; rm {0}; ln -s {1}/sub {0}; echo b > {0}/g",
        alias.display(),
        w.root.display()
    );
    let p = recorded(&w, &script);
    let _ = fs::remove_file(alias);
    assert!(
        pairs(&p, "outputs").iter().any(|(key, _)| key == "sub/g"),
        "{:?}",
        pairs(&p, "outputs")
    );
}

#[test]
fn reopening_pipe_descriptors_is_recordable() {
    for (name, directory) in [("dev", "/dev/fd"), ("thread", "/proc/thread-self/fd")] {
        let w = Ws::new(&format!("pipe-{name}"));
        w.syscall_probe();
        let p = recorded(&w, &format!("./syscall-probe pipe-fd {directory}"));
        assert!(reasons(&p).is_empty(), "{:?}", reasons(&p));
    }
}

#[test]
fn fchdir_then_relative_open_is_an_input() {
    let w = Ws::new("fchdir");
    w.syscall_probe();
    w.write("sub/f", "old");
    let p = recorded(&w, "./syscall-probe fchdir sub");
    assert!(
        pairs(&p, "inputs").contains(&("sub/f".into(), format!("f:{}", hash(b"old")))),
        "{:?}",
        pairs(&p, "inputs")
    );
}

#[test]
fn read_only_proc_self_cwd_is_an_input() {
    let w = Ws::new("read-only-proc");
    let p = recorded(&w, "cat /proc/self/cwd/in.txt >/dev/null");
    assert!(
        pairs(&p, "inputs").contains(&("in.txt".into(), format!("f:{}", hash(b"one")))),
        "{:?}",
        pairs(&p, "inputs")
    );
}

#[test]
#[ignore = "removed in Z1"]
fn unresolved_numeric_process_alias_refuses_recording() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("missing-proc-alias");
    let (status, err) = w.sh("cat /proc/99999999/cwd/in.txt >/dev/null 2>&1 || true");
    assert_eq!(status, 0, "{err}");
    assert!(
        err.contains("not recorded") && err.contains("process path alias"),
        "{err}"
    );
}

#[test]
fn retargeting_an_alias_via_a_different_spelling_clears_parent_cache() {
    let w = Ws::new("nested-outside-alias");
    w.write("sub/keep", "keep");
    let outside = std::env::temp_dir().join(format!("stoop-nested-alias-{}", std::process::id()));
    let _ = fs::remove_dir_all(&outside);
    fs::create_dir(&outside).unwrap();
    let x = outside.join("x");
    let y = outside.join("y");
    fs::create_dir(&y).unwrap();
    std::os::unix::fs::symlink(&y, &x).unwrap();
    std::os::unix::fs::symlink(&w.root, y.join("alias")).unwrap();
    let script = format!(
        "echo a > {}/alias/f; rm {}/alias; ln -s {}/sub {}/alias; echo b > {}/alias/g",
        x.display(),
        y.display(),
        w.root.display(),
        y.display(),
        x.display()
    );
    let p = recorded(&w, &script);
    let _ = fs::remove_dir_all(outside);
    assert!(
        pairs(&p, "outputs").iter().any(|(key, _)| key == "sub/g"),
        "{:?}",
        pairs(&p, "outputs")
    );
}

#[test]
fn retargeting_a_release_link_via_another_alias_records_the_new_target() {
    let w = Ws::new("nested-release-alias");
    w.write("build/build-1/keep", "one");
    w.write("build/build-2/keep", "two");
    std::os::unix::fs::symlink("build/current", w.root.join("out")).unwrap();
    std::os::unix::fs::symlink("build-1", w.root.join("build/current")).unwrap();
    let p = recorded(
        &w,
        "echo a > out/f; ln -sfn build-2 build/current; echo b > out/g",
    );
    assert!(
        pairs(&p, "outputs")
            .iter()
            .any(|(key, _)| key == "build/build-2/g"),
        "{:?}",
        pairs(&p, "outputs")
    );
}

#[test]
fn chained_magic_symlinks_do_not_resolve_again_in_the_recorder() {
    let w = Ws::new("chained-proc-link");
    w.write("config.txt", "root copy");
    w.write("sub/config.txt", "tracee copy");
    std::os::unix::fs::symlink("link-b", w.root.join("link-a")).unwrap();
    std::os::unix::fs::symlink("/proc/self/cwd/config.txt", w.root.join("link-b")).unwrap();
    let p = recorded(&w, "cd sub && cat ../link-a >/dev/null");
    let inputs = pairs(&p, "inputs");
    assert!(
        inputs.contains(&(
            "sub/config.txt".into(),
            format!("f:{}", hash(b"tracee copy"))
        )),
        "{inputs:?}"
    );
    assert!(
        !inputs.iter().any(|(path, _)| path.is_empty()),
        "{inputs:?}"
    );
    if support::observer() != support::Observer::Overlay {
        assert!(
            !inputs.iter().any(|(path, _)| path == "config.txt"),
            "{inputs:?}"
        );
    }
}

#[test]
fn reads_before_final_symlink_changes_keep_call_time_target() {
    use std::os::unix::fs::PermissionsExt;
    for (name, command, link, target, content) in [
        (
            "grep-retarget",
            "grep -q 1 l && ln -sfn t2.txt l",
            "l",
            "t1.txt",
            "1\n",
        ),
        (
            "cat-retarget",
            "cat l > out.txt && ln -sfn t2.txt l",
            "l",
            "t1.txt",
            "1\n",
        ),
        (
            "cat-remove",
            "cat l > out.txt && rm l",
            "l",
            "t1.txt",
            "1\n",
        ),
        (
            "cat-rename",
            "cat l > out.txt && mv l l2",
            "l",
            "t1.txt",
            "1\n",
        ),
        (
            "exec-retarget",
            "./run > out.txt && ln -sfn run2.sh run",
            "run",
            "run1.sh",
            "#!/bin/sh\necho one\n",
        ),
    ] {
        let w = Ws::new(name);
        w.write("t1.txt", "1\n");
        w.write("t2.txt", "2\n");
        w.write("run1.sh", "#!/bin/sh\necho one\n");
        w.write("run2.sh", "#!/bin/sh\necho two\n");
        for script in ["run1.sh", "run2.sh"] {
            fs::set_permissions(w.root.join(script), fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::os::unix::fs::symlink(target, w.root.join(link)).unwrap();
        let p = recorded(&w, command);
        let prefix = if name == "exec-retarget" { "x" } else { "f" };
        let expected = (
            target.to_string(),
            format!("{prefix}:{}", hash(content.as_bytes())),
        );
        assert!(
            pairs(&p, "inputs").contains(&expected),
            "{name}: {:?}",
            pairs(&p, "inputs")
        );
    }
}

#[test]
fn every_read_through_a_retargeted_directory_keeps_its_call_time_target() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let mut missing = Vec::new();
    for spelling in ["plain", "dotdot", "outside", "exec"] {
        for position in ["first", "second"] {
            let w = Ws::new(&format!("directory-target-{spelling}-{position}"));
            for dir in ["d1", "d2"] {
                w.write(&format!("{dir}/a.txt"), &format!("a {dir}\n"));
                w.write(&format!("{dir}/f.txt"), &format!("f {dir}\n"));
                w.write(
                    &format!("{dir}/run.sh"),
                    &format!("#!/bin/sh\necho {dir}\n"),
                );
                fs::set_permissions(
                    w.root.join(dir).join("run.sh"),
                    fs::Permissions::from_mode(0o755),
                )
                .unwrap();
            }
            symlink("d1", w.root.join("dl")).unwrap();
            let outside = w.root.with_extension("outside");
            let _ = fs::remove_dir_all(&outside);
            fs::create_dir(&outside).unwrap();
            symlink(w.root.join("d1"), outside.join("dl")).unwrap();
            let prefix = match spelling {
                "dotdot" => "dl/../dl".to_owned(),
                "outside" => outside.join("dl").display().to_string(),
                _ => "dl".to_owned(),
            };
            let target = if spelling == "exec" {
                "run.sh"
            } else {
                "f.txt"
            };
            let read = if spelling == "exec" {
                format!("{prefix}/{target} >/dev/null")
            } else {
                format!("cat {prefix}/{target} >/dev/null")
            };
            let ordered = if spelling == "exec" {
                if position == "first" {
                    format!("{read}; test -e {prefix}/a.txt")
                } else {
                    format!("test -e {prefix}/a.txt; {read}")
                }
            } else if position == "first" {
                format!("cat {prefix}/{target} {prefix}/a.txt >/dev/null")
            } else {
                format!("cat {prefix}/a.txt {prefix}/{target} >/dev/null")
            };
            let retarget = if spelling == "outside" {
                format!("ln -sfn \"$PWD/d2\" {prefix}")
            } else {
                "ln -sfn d2 dl".to_owned()
            };
            let p = recorded(&w, &format!("{ordered}; {retarget}"));
            let key = format!("d1/{target}");
            if !pairs(&p, "inputs").iter().any(|(path, _)| path == &key) {
                missing.push(format!("{spelling} {position}: {:?}", pairs(&p, "inputs")));
            }
            let _ = fs::remove_dir_all(outside);
        }
    }
    assert!(missing.is_empty(), "{}", missing.join("\n"));
}

fn assert_unkeyable_proc_fd_is_not_recorded(method: &str) {
    use std::os::unix::fs::PermissionsExt;
    let w = Ws::new(&format!("procfd-{method}"));
    w.write("interp", "#!/bin/sh\nexit 0\n");
    w.write("prog.sh", "#!./interp\n");
    for f in ["interp", "prog.sh"] {
        fs::set_permissions(w.root.join(f), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let setup = if method == "memfd" {
        "f=os.memfd_create(\"x\", 0); os.write(f, open(\"prog.sh\", \"rb\").read())"
    } else {
        "f=os.open(\"prog.sh\", os.O_RDONLY); os.unlink(\"prog.sh\")"
    };
    let (status, err) = w.sh(&format!(
        "python3 -c 'import os; {setup}; os.execv(\"/proc/self/fd/%d\" % f, [\"x\"])'"
    ));
    assert_eq!(status, 0, "{method}: {err}");
    assert!(
        err.contains("not recorded") && err.contains("unkeyable file descriptor"),
        "{method}: {err}"
    );
}

#[test]
#[ignore = "removed in Z1"]
fn execve_memfd_script_through_proc_fd_is_not_recorded() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    assert_unkeyable_proc_fd_is_not_recorded("memfd");
}

#[test]
#[ignore = "removed in Z1"]
fn execve_deleted_script_through_proc_fd_is_not_recorded() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    assert_unkeyable_proc_fd_is_not_recorded("deleted");
}

#[test]
fn removing_alias_target_invalidates_other_spelling() {
    let w = Ws::new("topology-remove");
    w.write("sub1/keep", "one");
    std::os::unix::fs::symlink("sub1", w.root.join("cur")).unwrap();
    std::os::unix::fs::symlink("cur", w.root.join("out")).unwrap();
    let p = recorded(&w, "echo a > out/f; rm -rf cur; mkdir cur; echo b > out/g");
    assert!(
        pairs(&p, "outputs").iter().any(|(key, _)| key == "cur/g"),
        "{:?}",
        pairs(&p, "outputs")
    );
}

#[test]
fn replacing_alias_by_rename_invalidates_other_spelling() {
    let w = Ws::new("topology-rename");
    w.write("sub1/keep", "one");
    w.write("sub2/keep", "two");
    std::os::unix::fs::symlink("sub1", w.root.join("cur")).unwrap();
    std::os::unix::fs::symlink("sub2", w.root.join("next")).unwrap();
    std::os::unix::fs::symlink("cur", w.root.join("out")).unwrap();
    let p = recorded(
        &w,
        "echo a > out/f; python3 -c 'import os; os.replace(\"next\", \"cur\")'; echo b > out/g",
    );
    assert!(
        pairs(&p, "outputs").iter().any(|(key, _)| key == "sub2/g"),
        "{:?}",
        pairs(&p, "outputs")
    );
}

#[test]
fn exchanging_aliases_by_rename_invalidates_other_spelling() {
    let w = Ws::new("topology-exchange");
    w.syscall_probe();
    w.write("s1/keep", "one");
    w.write("s2/keep", "two");
    std::os::unix::fs::symlink("s1", w.root.join("a")).unwrap();
    std::os::unix::fs::symlink("s2", w.root.join("b")).unwrap();
    std::os::unix::fs::symlink("a", w.root.join("out")).unwrap();
    let script = "set -e; echo a > out/f; ./syscall-probe exchange a b; echo b > out/g";
    let (status, stderr) = w.sh(script);
    if support::observer() == support::Observer::Overlay
        && std::env::var("STOOP_OVERLAY_TIERS").as_deref() == Ok("nfs-sudo")
    {
        assert_eq!(status, 1, "{stderr}");
        assert!(
            stderr.contains(&format!("rename-exchange errno={}", libc::EINVAL))
                || stderr.contains(&format!("rename-exchange errno={}", libc::EOPNOTSUPP)),
            "{stderr}"
        );
        assert_eq!(fs::read(w.root.join("s1/f")).unwrap(), b"a\n");
        assert!(!w.root.join("s1/g").exists());
        return;
    }
    assert_eq!(status, 0, "{stderr}");
    assert!(stderr.contains("stoop: recorded"), "{stderr}");
    let p = w.proof();
    assert!(
        pairs(&p, "outputs").iter().any(|(key, _)| key == "s2/g"),
        "{:?}",
        pairs(&p, "outputs")
    );
}

#[test]
fn replacing_symlink_destination_by_rename_invalidates_other_spelling() {
    let w = Ws::new("topology-rename-destination");
    w.write("sub1/keep", "one");
    w.write("p", "plain file");
    std::os::unix::fs::symlink("sub1", w.root.join("cur")).unwrap();
    std::os::unix::fs::symlink("cur", w.root.join("out")).unwrap();
    let p = recorded(&w, "echo a > out/f; python3 -c 'import os; os.replace(\"p\", \"cur\")'; rm cur; mkdir cur; echo b > out/g");
    assert!(
        pairs(&p, "outputs").iter().any(|(key, _)| key == "cur/g"),
        "{:?}",
        pairs(&p, "outputs")
    );
}

#[test]
fn creating_proc_cwd_alias_invalidates_cached_negative_walk() {
    let w = Ws::new("topology-create");
    w.write("sub/config.txt", "contents");
    let p = recorded(
        &w,
        "cd sub; (cat d/x 2>/dev/null; true); ln -s /proc/self/cwd d; cat d/config.txt",
    );
    assert!(
        pairs(&p, "inputs")
            .contains(&("sub/config.txt".into(), format!("f:{}", hash(b"contents")))),
        "{:?}",
        pairs(&p, "inputs")
    );
}

#[test]
fn app_working_directory_records_script_key_without_dot_components() {
    use std::os::unix::fs::PermissionsExt;
    let w = Ws::new("app-script-key");
    w.write("app/build.sh", "#!/bin/sh\nexit 0\n");
    fs::set_permissions(
        w.root.join("app/build.sh"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let (status, err) = w.sh_in("./build.sh", &w.root.join("app"));
    assert_eq!(status, 0, "{err}");
    let p = w.proof();
    let inputs = pairs(&p, "inputs");
    assert!(
        inputs.iter().any(|(path, _)| path == "app/build.sh"),
        "{inputs:?}"
    );
    assert!(
        !inputs
            .iter()
            .any(|(path, _)| path.contains("/./") || path.is_empty()),
        "{inputs:?}"
    );
}

#[test]
#[ignore = "removed in Z1"]
fn namespace_change_attempt_is_not_recorded() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("namespace-attempt");
    w.syscall_probe();
    let (status, err) = w.sh("./syscall-probe unshare ignored");
    assert_eq!(status, 0, "{err}");
    assert!(
        err.contains("not recorded") && err.contains("namespaces"),
        "{err}"
    );
    assert!(!w.store().join("proofs/t.json").exists());
}

#[test]
#[ignore = "removed in Z1"]
fn mount_api_and_namespace_clone_attempts_are_not_recorded() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    for op in [
        "mount",
        "umount2",
        "chroot",
        "pivot_root",
        "setns",
        "open_tree",
        "move_mount",
        "fsopen",
        "fsconfig",
        "fsmount",
        "fspick",
        "mount_setattr",
        "clone",
        "clone3",
    ] {
        let w = Ws::new(&format!("namespace-{op}"));
        w.syscall_probe();
        let (status, err) = w.sh(&format!("./syscall-probe namespace-call {op}"));
        assert_eq!(status, 0, "{op}: {err}");
        assert!(err.contains("not recorded"), "{op}: {err}");
        assert!(!w.store().join("proofs/t.json").exists(), "{op}: {err}");
    }
}

#[test]
fn pinned_concurrent_retarget_has_no_stale_output_after_changer_sleeps_or_exits() {
    use std::os::unix::fs::symlink;
    for variant in ["sleep", "exit"] {
        for trial in 0..40 {
            let w = Ws::new(&format!("pending-{variant}-{trial}"));
            w.write("sub/keep", "keep");
            let outside = w.root.with_extension("pending");
            let _ = fs::remove_dir_all(&outside);
            fs::create_dir(&outside).unwrap();
            let x = outside.join("x");
            let y = outside.join("y");
            fs::create_dir(&y).unwrap();
            symlink(&y, &x).unwrap();
            symlink(&w.root, y.join("alias")).unwrap();
            let delay = if variant == "sleep" {
                "time.sleep(0.4)"
            } else {
                ""
            };
            let change = format!(
                "import os,time; time.sleep(0.03); os.symlink({:?}, {:?}); os.replace({:?}, {:?}); {delay}",
                w.root.join("sub"), y.join("next"), y.join("next"), y.join("alias")
            );
            let script = format!(
                "(i=0; while [ ! -e stop ] && [ $i -lt 50000 ]; do echo x > {}/alias/b; i=$((i+1)); done) & B=$!; python3 -c '{}' & A=$!; while [ \"$(readlink {}/alias)\" != \"$PWD/sub\" ]; do sleep 0.005; done; : > stop; wait $B; echo g > {}/alias/g; wait $A",
                x.display(), change, y.display(), x.display()
            );
            let (status, err) = w.sh_with_affinity(&script, &w.root, true);
            assert_eq!(status, 0, "{variant} trial {trial}: {err}");
            assert!(
                err.contains("stoop: recorded "),
                "{variant} trial {trial}: {err}"
            );
            let p = w.proof();
            assert!(
                pairs(&p, "outputs").iter().any(|(key, _)| key == "sub/g"),
                "{variant} trial {trial}: {:?}; removed {:?}",
                pairs(&p, "outputs"),
                removed(&p)
            );
            let _ = fs::remove_dir_all(outside);
        }
    }
}

#[test]
fn concurrent_alias_retargets_do_not_leave_stale_cached_parents() {
    for trial in 0..6 {
        let w = Ws::new(&format!("topology-race-{trial}"));
        w.write("sub/keep", "keep");
        w.write("race.py", include_str!("fixtures/topology_race.py"));
        let outside =
            std::env::temp_dir().join(format!("stoop-race-{}-{trial}", std::process::id()));
        let _ = fs::remove_dir_all(&outside);
        fs::create_dir(&outside).unwrap();
        let x = outside.join("x");
        let y = outside.join("y");
        fs::create_dir(&y).unwrap();
        std::os::unix::fs::symlink(&y, &x).unwrap();
        std::os::unix::fs::symlink(&w.root, y.join("alias")).unwrap();
        let script = format!(
            "python3 race.py {} {} {}",
            x.display(),
            y.display(),
            w.root.display()
        );
        let p = recorded(&w, &script);
        let _ = fs::remove_dir_all(outside);
        assert!(
            pairs(&p, "outputs")
                .iter()
                .any(|(key, _)| key == "sub/final"),
            "trial {trial}: {:?}",
            pairs(&p, "outputs")
        );
    }
}

#[test]
#[ignore = "removed in Z1"]
fn executing_an_unkeyable_memfd_refuses_recording() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("fexecve-memfd");
    let script = "python3 -c 'import os; f=os.memfd_create(\"stoop\", 0); os.write(f, open(\"/bin/sh\", \"rb\").read()); os.execve(f, [\"sh\", \"-c\", \"exit 0\"], os.environ)'";
    let (status, err) = w.sh(script);
    assert_eq!(status, 0, "{err}");
    assert!(
        err.contains("not recorded") && err.contains("unkeyable file descriptor"),
        "{err}"
    );
}

#[test]
fn absolute_dot_components_do_not_enter_recorded_keys() {
    let w = Ws::new("absolute-dot-key");
    let p = recorded(&w, "cat \"$PWD/./in.txt\" >/dev/null");
    let inputs = pairs(&p, "inputs");
    assert!(inputs.iter().any(|(key, _)| key == "in.txt"), "{inputs:?}");
    assert!(
        !inputs
            .iter()
            .any(|(key, _)| key.contains("/./") || key.starts_with("./")),
        "{inputs:?}"
    );
}

#[test]
fn repository_root_symlink_does_not_create_empty_input_key() {
    let w = Ws::new("root-symlink-key");
    std::os::unix::fs::symlink(".", w.root.join("selfref")).unwrap();
    let p = recorded(&w, "cat selfref/in.txt >/dev/null");
    let inputs = pairs(&p, "inputs");
    assert!(!inputs.iter().any(|(key, _)| key.is_empty()), "{inputs:?}");
}

#[test]
fn coincident_parent_and_replaced_directory_reads_keep_call_time_targets() {
    for case in ["coincident", "dirswap"] {
        let w = Ws::new(&format!("call-time-{case}"));
        w.write("a.txt", "a root\n");
        w.write("f.txt", "f root\n");
        w.write("d1/keep", "keep\n");
        w.write("dx/keep", "keep\n");
        w.write("sub/d2x/keep", "keep\n");
        w.write("sub/a.txt", "a sub\n");
        w.write("sub/f.txt", "f sub\n");
        std::os::unix::fs::symlink("d1", w.root.join("dl")).unwrap();
        let command = if case == "coincident" {
            "cat dl/../a.txt dl/../f.txt > out.txt && ln -sfn sub/d2x dl"
        } else {
            "cat dx/../f.txt > out.txt && python3 -c 'import os; os.unlink(\"dx/keep\"); os.rmdir(\"dx\"); os.symlink(\"sub/d2x\", \"dx\")'"
        };
        let p = recorded(&w, command);
        assert!(
            pairs(&p, "inputs").contains(&("f.txt".into(), format!("f:{}", hash(b"f root\n")))),
            "{case}: {:?}",
            pairs(&p, "inputs")
        );
    }
}

#[test]
fn direct_nonread_observations_keep_call_time_target() {
    for op in ["chdir", "tmpfile", "mkdir", "chmod"] {
        let w = Ws::new(&format!("observation-{op}"));
        w.write("d1/a.txt", "a\n");
        w.write("d1/sub/keep", "keep\n");
        w.write("d2/sub/keep", "other\n");
        std::os::unix::fs::symlink("d1", w.root.join("dl")).unwrap();
        let action = match op {
            "tmpfile" if support::observer() == support::Observer::Overlay => "exec(\"import ctypes,errno\\nc=ctypes.CDLL(None,use_errno=True)\\nfd=c.open(b\\\"dl/../dl/sub\\\",os.O_TMPFILE|os.O_WRONLY,0o600)\\nassert fd == -1 and ctypes.get_errno() == errno.EOPNOTSUPP, (fd,ctypes.get_errno())\")",
            "chdir" => "os.chdir(\"dl/../dl/sub\")",
            "tmpfile" => "os.close(os.open(\"dl/../dl/sub\", os.O_TMPFILE | os.O_WRONLY, 0o600))",
            "mkdir" => "exec(\"try:\\n os.mkdir(\\\"dl/../dl/sub\\\")\\n raise SystemExit(1)\\nexcept FileExistsError:\\n pass\")",
            _ => "os.chmod(\"dl/../dl/sub\", 0o755)",
        };
        let command = format!(
            "python3 -c 'import os; open(\"dl/../dl/a.txt\").read(); {action}' && ln -sfn d2 dl"
        );
        let p = recorded(&w, &command);
        if support::observer() == support::Observer::Overlay {
            if op == "chmod" {
                for field in ["outputs", "priors"] {
                    assert!(
                        pairs(&p, field).contains(&("d1/sub".into(), "d".into())),
                        "{op}: {field}: {p}"
                    );
                }
            } else {
                assert!(
                    pairs(&p, "inputs").iter().any(|(key, _)| key == "d1/sub"),
                    "{op}: {p}"
                );
            }
            for field in ["inputs", "outputs", "priors"] {
                assert!(
                    !pairs(&p, field)
                        .iter()
                        .any(|(key, _)| key == "d2/sub" || key.starts_with("d2/sub/")),
                    "{op}: {field}: {p}"
                );
            }
        } else {
            assert!(
                pairs(&p, "inputs").iter().any(|(key, _)| key == "d1/sub"),
                "{op}: {p}"
            );
        }
    }
}

#[test]
fn second_absence_probe_keeps_the_physical_missing_path() {
    use std::os::unix::fs::symlink;
    for case in ["dotdot", "outside"] {
        let w = Ws::new(&format!("absence-{case}"));
        w.write("sub/d1n/keep", "keep\n");
        w.write("d1/keep", "keep\n");
        symlink("sub/d1n", w.root.join("dln")).unwrap();
        let outside = w.root.with_extension("absence");
        let _ = fs::remove_dir_all(&outside);
        fs::create_dir(&outside).unwrap();
        symlink(w.root.join("d1"), outside.join("dl")).unwrap();
        let prefix = if case == "dotdot" {
            "dln/../missing".to_owned()
        } else {
            format!("{}/dl/missing", outside.display())
        };
        let command = format!("python3 -c 'import os; os.path.exists(\"{prefix}/a.txt\"); assert not os.path.exists(\"{prefix}/x.txt\")'; echo ok > out.txt");
        let p = recorded(&w, &command);
        let key = match (case, support::observer()) {
            ("dotdot", support::Observer::Overlay) => "sub/missing",
            ("outside", support::Observer::Overlay) => "d1/missing",
            ("dotdot", _) => "sub/missing/x.txt",
            _ => "d1/missing/x.txt",
        };
        assert!(
            pairs(&p, "inputs").contains(&(key.into(), "a".into())),
            "{case}: {:?}",
            pairs(&p, "inputs")
        );
        let _ = fs::remove_dir_all(outside);
    }
}

#[test]
#[ignore = "removed in Z1"]
fn open_by_handle_attempt_is_not_recorded() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("open-by-handle");
    w.syscall_probe();
    let (status, err) = w.sh("./syscall-probe open-by-handle ignored");
    assert_eq!(status, 0, "{err}");
    assert!(
        err.contains("not recorded") && err.contains("file by handle"),
        "{err}"
    );
}

/// Compares the capture workloads on the same runner with fresh proof stores.
#[test]
fn read_identity_timing_fixture() {
    use std::time::{Duration, Instant};

    let Some(base) = std::env::var_os("STOOP_BENCH_BASE_BIN") else {
        eprintln!("read identity timing not run: STOOP_BENCH_BASE_BIN is unset");
        return;
    };
    let base = fs::canonicalize(base).unwrap();
    let head = fs::canonicalize(env!("CARGO_BIN_EXE_stoop")).unwrap();
    let w = Ws::new("read-identity-timing");
    w.init_git();
    fs::create_dir_all(w.root.join("reads")).unwrap();
    fs::create_dir_all(w.root.join("racy")).unwrap();
    for i in 0..10_000 {
        fs::write(w.root.join(format!("reads/{i:05}")), b"input\n").unwrap();
    }
    for i in 0..1_000 {
        let directory = w.root.join(format!("dirs/{i:04}"));
        fs::create_dir_all(&directory).unwrap();
        for j in 0..10 {
            fs::write(directory.join(format!("{j:02}")), b"entry\n").unwrap();
        }
    }
    for i in 0..128 {
        fs::write(w.root.join(format!("racy/{i:03}")), b"input\n").unwrap();
    }
    w.commit_all();
    std::thread::sleep(Duration::from_millis(2_200));

    for (workload, script, expected_count) in [
        ("reads-10k", "cat reads/* >/dev/null", 10_000),
        (
            "listdirs-1k",
            "find dirs -mindepth 2 -maxdepth 2 -print >/dev/null",
            1_000,
        ),
        ("racy-128", "cat racy/* >/dev/null", 128),
    ] {
        for iteration in 0..3 {
            let binaries = if iteration % 2 == 0 {
                [("base", &base), ("head", &head)]
            } else {
                [("head", &head), ("base", &base)]
            };
            for (label, binary) in binaries {
                if workload == "racy-128" {
                    for i in 0..128 {
                        fs::write(w.root.join(format!("racy/{i:03}")), b"input\n").unwrap();
                    }
                }
                let store = w
                    .root
                    .join(".git")
                    .join(format!("identity-{workload}-{iteration}-{label}"));
                let mut command = support::command(binary);
                clear_git_env(&mut command);
                let started = Instant::now();
                let out = command
                    .args(["run", "--root"])
                    .arg(&w.root)
                    .args(["--key", "bench", "--", "sh", "-c", script])
                    .current_dir(&w.root)
                    .env("STOOP_STORE", &store)
                    .env("HOME", w.store().join("home"))
                    .env("XDG_CONFIG_HOME", w.store().join("xdg"))
                    .env_remove("STOOP_FULL")
                    .env_remove("STOOP_OFF")
                    .env_remove("GITHUB_ACTIONS")
                    .env_remove("RUNNER_TEMP")
                    .env_remove("STOOP_SYNC")
                    .env_remove("STOOP_SYNC_WRITE")
                    .output()
                    .unwrap();
                let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
                let stderr = String::from_utf8_lossy(&out.stderr);
                eprintln!("stoop identity benchmark: workload={workload} pair={} revision={label} elapsed_ms={elapsed_ms:.3}\n{stderr}", iteration + 1);
                assert!(
                    out.status.success() && stderr.contains("stoop: recorded"),
                    "{stderr}"
                );
                let proof: Value =
                    serde_json::from_slice(&fs::read(store.join("proofs/bench.json")).unwrap())
                        .unwrap();
                let count = proof["proofs"][0]["inputs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|item| {
                        let path = item["path"].as_str().unwrap();
                        match workload {
                            "reads-10k" => path.starts_with("reads/"),
                            "racy-128" => path.starts_with("racy/"),
                            _ => {
                                path.starts_with("dirs/")
                                    && path.split('/').count() == 2
                                    && item["id"].as_str().is_some_and(|id| id.starts_with("dl:"))
                            }
                        }
                    })
                    .count();
                assert_eq!(count, expected_count, "{workload}: recorded {count}");
            }
        }
    }
    fs::remove_dir_all(&w.root).unwrap();
}

const MISSING_SOCKET_CONNECT: &str = r#"python3 -c 'import errno, socket; s = socket.socket(socket.AF_UNIX); assert s.connect_ex("service.sock") in (0, errno.ENOENT, errno.ECONNREFUSED); s.close()'"#;
const LOCAL_CONNECT_REFUSAL: &str = "it connected to a local service (service.sock), whose behavior a file trace cannot see; pass --allow-network to record it anyway";

#[test]
#[ignore = "removed in Z1"]
fn connect_missing_path_is_recorded_and_misses_when_it_appears() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("connect-missing");
    let proof = recorded(&w, MISSING_SOCKET_CONNECT);
    assert!(
        pairs(&proof, "inputs").contains(&("service.sock".to_owned(), "a".to_owned())),
        "missing socket path must be recorded as absent"
    );
    assert!(pairs(&proof, "inputs").contains(&(
        w.root.join("service.sock").to_str().unwrap().to_owned(),
        "socket:absent".to_owned()
    )));
    assert!(pairs(&proof, "inputs").contains(&(
        fs::canonicalize(&w.root)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned(),
        "socket:root".to_owned()
    )));
    let (_, skipped) = w.sh(MISSING_SOCKET_CONNECT);
    assert!(skipped.contains("stoop: skip"), "{skipped}");
    let listener = std::os::unix::net::UnixListener::bind(w.root.join("service.sock")).unwrap();
    let (_, missed) = w.sh(MISSING_SOCKET_CONNECT);
    assert!(
        !missed.contains("stoop: skip") && missed.contains("service.sock"),
        "appearing socket path must name the miss: {missed}"
    );
    drop(listener);
    w.clean();
}

#[test]
#[ignore = "removed in Z1"]
fn socket_proof_carries_option_identity_and_a_pre_option_copy_is_cold() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("socket-options");
    let proof = recorded(&w, MISSING_SOCKET_CONNECT);
    assert_eq!(proof["allow_network"], false);
    let inputs = pairs(&proof, "inputs");
    assert!(
        inputs.iter().any(|(_, id)| id == "socket:absent"),
        "socket proof omitted the absence fact"
    );
    assert!(
        inputs.iter().any(|(_, id)| id == "socket:root"),
        "socket proof omitted the checkout root"
    );

    let path = w.store().join("proofs/t.json");
    let mut file: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    file["proofs"][0]
        .as_object_mut()
        .unwrap()
        .remove("allow_network");
    fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
    let (status, missed) = w.sh(MISSING_SOCKET_CONNECT);
    assert_eq!(status, 0, "{missed}");
    assert!(
        !missed.contains("stoop: skip") && missed.contains("options changed"),
        "pre-option socket proof was not cold: {missed}"
    );
    let (status, skipped) = w.sh(MISSING_SOCKET_CONNECT);
    assert_eq!(status, 0, "{skipped}");
    assert!(
        skipped.contains("stoop: skip"),
        "current socket proof did not skip: {skipped}"
    );
    w.clean();
}

#[test]
#[ignore = "removed in Z1"]
fn socket_proof_from_another_checkout_cannot_skip() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let producer = Ws::new("socket-producer");
    let consumer = Ws::new("socket-consumer");
    for ws in [&producer, &consumer] {
        ws.init_git();
        ws.git(&[
            "remote",
            "add",
            "origin",
            "https://example.invalid/stoop/test.git",
        ]);
        fs::create_dir(ws.root.join(".stoop")).unwrap();
    }
    let script = r#"python3 -c 'import errno,socket; s=socket.socket(socket.AF_UNIX); assert s.connect_ex(".stoop/s") == errno.ENOENT'"#;
    let proof = recorded(&producer, script);
    assert!(pairs(&proof, "inputs").contains(&(
        fs::canonicalize(&producer.root)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned(),
        "socket:root".to_owned()
    )));
    let listener = std::os::unix::net::UnixListener::bind(consumer.root.join(".stoop/s")).unwrap();
    let mut command = support::stoop();
    clear_git_env(&mut command);
    let output = command
        .args(["run", "--observer", "ptrace", "--root"])
        .arg(&consumer.root)
        .args(["--key", "t", "--", "sh", "-c", script])
        .current_dir(&consumer.root)
        .env("STOOP_STORE", producer.store())
        .env("HOME", producer.store().join("home"))
        .env("XDG_CONFIG_HOME", producer.store().join("xdg"))
        .env_remove("STOOP_FULL")
        .env_remove("STOOP_OFF")
        .env_remove("GITHUB_ACTIONS")
        .env_remove("RUNNER_TEMP")
        .env_remove("STOOP_MATRIX")
        .env_remove("STOOP_SYNC")
        .env_remove("STOOP_SYNC_WRITE")
        .env_remove("STOOP_ENV_SALT")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(!stderr.contains("stoop: skip"), "{stderr}");
    assert!(
        stderr.contains("socket proof belongs to another checkout"),
        "{stderr}"
    );
    assert!(stderr.contains(".stoop/s"), "{stderr}");
    drop(listener);
    producer.clean();
    fs::remove_dir_all(&consumer.root).unwrap();
}

fn socket_script(path: &std::path::Path) -> String {
    let name = path.to_str().unwrap();
    format!(
        r#"python3 -c 'import errno, socket; s = socket.socket(socket.AF_UNIX); assert s.connect_ex({name:?}) in (0, errno.ENOENT); s.close()'"#
    )
}

fn assert_socket_absence_is_checked(w: &Ws, path: &std::path::Path) {
    let script = socket_script(path);
    let proof = recorded(w, &script);
    assert!(
        pairs(&proof, "inputs").contains(&(
            path.to_str().unwrap().to_owned(),
            "socket:absent".to_owned()
        )),
        "the socket absence must be bound to the proof: {proof}"
    );
    let (_, skipped) = w.sh(&script);
    assert!(skipped.contains("stoop: skip"), "{skipped}");
    let (code, explanation) = w.explain(&script);
    assert_eq!(code, 0, "{explanation}");
    let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
    let (code, explanation) = w.explain(&script);
    assert_eq!(code, 1, "{explanation}");
    assert!(
        explanation.contains(path.to_str().unwrap()),
        "{explanation}"
    );
    let (_, missed) = w.sh(&script);
    assert!(
        !missed.contains("stoop: skip") && missed.contains(path.to_str().unwrap()),
        "the listener must invalidate the proof and name its path: {missed}"
    );
    drop(listener);
}

#[test]
#[ignore = "removed in Z1"]
fn connect_missing_default_ignored_path_is_checked() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("connect-ignored");
    fs::create_dir(w.root.join(".stoop")).unwrap();
    assert_socket_absence_is_checked(&w, &w.root.join(".stoop/service.sock"));
    w.clean();
}

#[test]
#[ignore = "removed in Z1"]
fn connect_missing_user_ignored_path_is_checked() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("connect-user-ignored");
    w.write(".stoopignore", "ignored\n");
    fs::create_dir(w.root.join("ignored")).unwrap();
    assert_socket_absence_is_checked(&w, &w.root.join("ignored/service.sock"));
    w.clean();
}

#[test]
#[ignore = "removed in Z1"]
fn connect_missing_outside_path_is_checked() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("connect-outside");
    let outside = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join(format!("socket-{}-outside", std::process::id()));
    fs::create_dir_all(&outside).unwrap();
    assert_socket_absence_is_checked(&w, &outside.join("s"));
    fs::remove_dir_all(outside).unwrap();
    w.clean();
}

#[test]
#[ignore = "removed in Z1"]
fn connect_dangling_link_to_outside_socket_is_refused() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    use std::os::unix::fs::symlink;
    let w = Ws::new("connect-link");
    let outside = w.root.with_extension("socket-target");
    fs::create_dir_all(&outside).unwrap();
    let target = outside.join("service.sock");
    let link = w.root.join("service.sock");
    symlink(&target, &link).unwrap();
    let script = socket_script(&link);
    let (code, stderr) = w.sh(&script);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stderr.contains("not recorded") && stderr.contains("local service"),
        "{stderr}"
    );
    fs::remove_dir_all(outside).unwrap();
    fs::remove_dir_all(&w.root).unwrap();
    let _ = fs::remove_dir_all(w.store());
}

#[test]
#[ignore = "removed in Z1"]
fn socket_absence_refuses_a_rebound_checkout_root() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("connect-root-rebound");
    let moved = w.root.with_extension("moved");
    let replacement = w.root.with_extension("replacement");
    fs::create_dir_all(&replacement).unwrap();
    let script = format!(
        "python3 -c 'import errno,os,socket,sys; os.rename(sys.argv[1],sys.argv[2]); os.symlink(sys.argv[3],sys.argv[1]); s=socket.socket(socket.AF_UNIX); assert s.connect_ex(\"service.sock\") == errno.ENOENT' '{}' '{}' '{}'",
        w.root.display(), moved.display(), replacement.display()
    );
    let (code, stderr) = w.sh(&script);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stderr.contains("not recorded") && stderr.contains("local service"),
        "{stderr}"
    );
    fs::remove_file(&w.root).unwrap();
    fs::rename(&moved, &w.root).unwrap();
    fs::remove_dir_all(replacement).unwrap();
    fs::remove_dir_all(&w.root).unwrap();
    let _ = fs::remove_dir_all(w.store());
}

#[test]
#[ignore = "removed in Z1"]
fn connect_live_listener_is_refused() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("connect-live");
    let _listener = std::os::unix::net::UnixListener::bind(w.root.join("service.sock")).unwrap();
    let script = r#"python3 -c 'import socket; s = socket.socket(socket.AF_UNIX); assert s.connect_ex("service.sock") == 0; s.close()'"#;
    let (code, err) = w.sh(script);
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains(LOCAL_CONNECT_REFUSAL),
        "live listener must be refused: {err}"
    );
    let _ = fs::remove_dir_all(&w.root);
    let _ = fs::remove_dir_all(w.store());
}

#[test]
#[ignore = "removed in Z1"]
fn connect_refused_socket_without_listener_is_refused() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("connect-refused");
    drop(std::os::unix::net::UnixListener::bind(w.root.join("service.sock")).unwrap());
    let script = r#"python3 -c 'import errno, socket; s = socket.socket(socket.AF_UNIX); assert s.connect_ex("service.sock") == errno.ECONNREFUSED; s.close()'"#;
    let (code, err) = w.sh(script);
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains(LOCAL_CONNECT_REFUSAL),
        "refused socket must be refused: {err}"
    );
    let _ = fs::remove_dir_all(&w.root);
    let _ = fs::remove_dir_all(w.store());
}

#[test]
#[ignore = "removed in Z1"]
fn connect_nonblocking_live_listener_is_refused() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("connect-nonblocking");
    let _listener = std::os::unix::net::UnixListener::bind(w.root.join("service.sock")).unwrap();
    let script = r#"python3 -c 'import errno, socket; s = socket.socket(socket.AF_UNIX); s.setblocking(False); assert s.connect_ex("service.sock") in (0, errno.EINPROGRESS); s.close()'"#;
    let (code, err) = w.sh(script);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains(LOCAL_CONNECT_REFUSAL), "{err}");
    let _ = fs::remove_dir_all(&w.root);
    let _ = fs::remove_dir_all(w.store());
}

#[test]
#[ignore = "removed in Z1"]
fn connect_allow_network_still_records_a_live_connection() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("connect-allow-network");
    let _listener = std::os::unix::net::UnixListener::bind(w.root.join("service.sock")).unwrap();
    let output = support::stoop()
        .args([
            "run",
            "--observer",
            "ptrace",
            "--allow-network",
            "--root",
            ".",
            "--key",
            "t",
            "--",
            "python3",
            "-c",
            r#"import socket; s = socket.socket(socket.AF_UNIX); assert s.connect_ex("service.sock") == 0; s.close()"#,
        ])
        .current_dir(&w.root)
        .env("STOOP_STORE", w.store())
        .env("HOME", w.store().join("home"))
        .env("XDG_CONFIG_HOME", w.store().join("xdg"))
        .env_remove("STOOP_FULL")
        .env_remove("STOOP_OFF")
        .env_remove("GITHUB_ACTIONS")
        .env_remove("RUNNER_TEMP")
        .env_remove("STOOP_SYNC")
        .env_remove("STOOP_SYNC_WRITE")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{err}");
    assert!(err.contains("stoop: recorded"), "{err}");
    w.clean();
}

#[test]
#[ignore = "removed in Z1"]
fn connect_threads_missing_and_live_are_refused() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("connect-threads");
    let listener = std::os::unix::net::UnixListener::bind(w.root.join("service.sock")).unwrap();
    let root = w.root.clone();
    let server = std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        for _ in 0..1000 {
            if root.join("missing-done").exists() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("missing connection did not finish");
    });
    let script = r#"python3 -c '
import errno, socket, threading
barrier = threading.Barrier(3)
results = {}
def connect(name, path):
    s = socket.socket(socket.AF_UNIX)
    barrier.wait()
    results[name] = s.connect_ex(path)
    s.close()
threads = [threading.Thread(target=connect, args=("missing", "missing.sock")),
           threading.Thread(target=connect, args=("live", "service.sock"))]
for thread in threads: thread.start()
barrier.wait()
for thread in threads: thread.join()
assert results == {"missing": errno.ENOENT, "live": 0}, results
open("missing-done", "w").close()
'"#;
    let (code, err) = w.sh(script);
    server.join().unwrap();
    assert_eq!(code, 0, "{err}");
    assert!(err.contains(LOCAL_CONNECT_REFUSAL), "{err}");
    let _ = fs::remove_dir_all(&w.root);
    let _ = fs::remove_dir_all(w.store());
}

#[test]
#[ignore = "removed in Z1"]
fn connect_missing_abstract_socket_is_still_refused() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("connect-abstract");
    let script = format!(
        r#"python3 -c 'import socket; s = socket.socket(socket.AF_UNIX); assert s.connect_ex("\x00stoop-no-listener-{}") != 0; s.close()'"#,
        std::process::id()
    );
    let (code, err) = w.sh(&script);
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("it connected to a local service (an abstract socket), whose behavior a file trace cannot see; pass --allow-network to record it anyway"),
        "{err}"
    );
    let _ = fs::remove_dir_all(&w.root);
    let _ = fs::remove_dir_all(w.store());
}

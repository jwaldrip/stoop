//! Integration checks for the opt-in CPython runtime hook.

mod common;
mod support;

#[cfg(unix)]
use common::shim::tracer;
#[cfg(any(debug_assertions, unix))]
use common::shim::{require, ShimFixture};
#[cfg(debug_assertions)]
use serde_json::Value;
#[cfg(debug_assertions)]
use std::path::Path;
#[cfg(any(debug_assertions, unix))]
use std::path::PathBuf;
#[cfg(any(debug_assertions, unix))]
use std::process::{Command, Output};

#[cfg(any(debug_assertions, unix))]
fn python() -> Option<PathBuf> {
    require("python", if cfg!(windows) { "python" } else { "python3" })
}

#[cfg(debug_assertions)]
#[test]
fn python_loads_and_reports_dynamic_environment() {
    let Some(python) = python() else { return };
    let fixture = ShimFixture::new("python-loads");
    fixture.write(
        "main.py",
        "import os\nprint(os.environ.get('GITHUB_' + 'STOOP_PROBE', 'unset'))\n",
    );
    let argv = [python.to_str().unwrap(), "main.py"];
    let events = fixture.events(
        &argv,
        &[("STOOP_SHIMS", "python"), ("STOOP_SHIM_DIAGNOSTIC", "1")],
    );
    assert!(
        events
            .iter()
            .any(|e| e["t"] == "hello" && e["rt"] == "python"),
        "{events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e["t"] == "env" && e["name"] == "GITHUB_STOOP_PROBE"),
        "{events:?}"
    );
}

#[cfg(debug_assertions)]
fn events(fixture: &ShimFixture, argv: &[&str], extra: &[(&str, &str)]) -> Vec<Value> {
    let mut env = vec![("STOOP_SHIMS", "python"), ("STOOP_SHIM_DIAGNOSTIC", "1")];
    env.extend_from_slice(extra);
    fixture.events(argv, &env)
}

#[cfg(debug_assertions)]
fn retained_streams(directory: &Path) -> Vec<Vec<Value>> {
    fn visit(directory: &Path, streams: &mut Vec<Vec<Value>>) {
        let Ok(entries) = std::fs::read_dir(directory) else {
            return;
        };
        for entry in entries.map(Result::unwrap) {
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                visit(&path, streams);
            } else if path.extension().is_some_and(|ext| ext == "ndjson") {
                let text = std::fs::read_to_string(&path).unwrap();
                let events: Vec<Value> = text
                    .lines()
                    .map(|line| serde_json::from_str(line).unwrap())
                    .collect();
                if events.is_empty() {
                    continue;
                }
                assert_eq!(events[0]["t"], "hello");
                let filename = format!(
                    "{}-{}.ndjson",
                    events[0]["pid"],
                    events[0]["inst"].as_str().unwrap()
                );
                assert_eq!(path.file_name().unwrap(), filename.as_str());
                for (index, event) in events.iter().enumerate() {
                    assert_eq!(event["seq"], index as u64, "{path:?}: {events:?}");
                }
                streams.push(events);
            }
        }
    }
    let mut streams = Vec::new();
    visit(directory, &mut streams);
    streams
}

#[cfg(any(debug_assertions, unix))]
fn output_text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[cfg(unix)]
fn success(output: &Output) -> String {
    let text = output_text(output);
    assert!(output.status.success(), "{text}");
    text
}

#[cfg(debug_assertions)]
#[test]
fn python_loads_in_child_and_shell_grandchild() {
    let Some(python) = python() else { return };
    let fixture = ShimFixture::new("python-propagation");
    fixture.write(
        "main.py",
        r#"import os, subprocess, sys
subprocess.check_call([sys.executable, '-c', "import os; os.getenv('GITHUB_CHILD')"])
if os.name != 'nt':
    subprocess.check_call(['/bin/sh', '-c', 'exec "$1" -c "$2"', 'sh', sys.executable, "import os; os.getenv('GITHUB_GRANDCHILD')"])
"#,
    );
    let argv = [python.to_str().unwrap(), "main.py"];
    let seen = events(&fixture, &argv, &[]);
    let hellos: Vec<_> = seen
        .iter()
        .filter(|e| e["t"] == "hello" && e["rt"] == "python")
        .collect();
    assert!(
        hellos.len() >= if cfg!(windows) { 2 } else { 3 },
        "{seen:?}"
    );
    assert!(seen.iter().any(|e| e["t"] == "spawn"), "{seen:?}");
    assert!(seen.iter().any(|e| e["name"] == "GITHUB_CHILD"), "{seen:?}");
    if cfg!(unix) {
        assert!(
            seen.iter().any(|e| e["name"] == "GITHUB_GRANDCHILD"),
            "{seen:?}"
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn python_file_events_distinguish_reads_failures_and_write_intent() {
    let Some(python) = python() else { return };
    let fixture = ShimFixture::new("python-files");
    fixture.write("input.txt", "input");
    fixture.write("duplex.txt", "duplex");
    fixture.write("pathlike.txt", "pathlike");
    fixture.write("keyword.txt", "keyword");
    fixture.write("sub/dirfd.txt", "dirfd");
    fixture.write("target/changed.txt", "target");
    fixture.write(
        "main.py",
        r#"import os
with open('input.txt') as stream: assert stream.read() == 'input'
try: open('missing.txt')
except FileNotFoundError: pass
with open('write-only.txt', 'w') as stream: stream.write('x')
with open('truncate-only.txt', 'w+') as stream: stream.write('x')
with open('append-only.txt', 'a+') as stream: stream.write('x')
with open('create-only.txt', 'x+') as stream: stream.write('x')
with open('duplex.txt', 'r+') as stream: assert stream.read() == 'duplex'
fd = os.open('duplex.txt', os.O_RDWR)
os.close(fd)
os.stat('input.txt')
os.lstat('input.txt')
assert os.access('input.txt', os.R_OK)
class PathLike:
    calls = 0
    def __fspath__(self):
        self.calls += 1
        return 'pathlike.txt'
path = PathLike()
os.stat(path)
assert path.calls == 1
os.stat(path='keyword.txt')
os.listdir('.')
try: os.listdir('missing-directory')
except OSError: pass
with os.scandir('.') as entries: list(entries)
if os.name != 'nt':
    os.symlink('input.txt', 'input-link')
    assert os.readlink('input-link') == 'input.txt'
    fd = os.open('sub', os.O_RDONLY)
    try: os.stat('dirfd.txt', dir_fd=fd)
    finally: os.close(fd)
    class ChangingPath:
        def __fspath__(self):
            os.chdir('target')
            return 'changed.txt'
    os.stat(ChangingPath())
"#,
    );
    let argv = [python.to_str().unwrap(), "main.py"];
    let seen = events(&fixture, &argv, &[]);
    let has = |op: &str, tail: &str, ok: bool| {
        seen.iter().any(|e| {
            e["t"] == "file"
                && e["op"] == op
                && e["ok"] == ok
                && e["p"].as_str().is_some_and(|path| path.ends_with(tail))
        })
    };
    assert!(has("open", "input.txt", true), "{seen:?}");
    assert!(has("open", "missing.txt", false), "{seen:?}");
    assert!(has("open", "duplex.txt", true), "{seen:?}");
    for op in ["stat", "lstat", "access"] {
        assert!(has(op, "input.txt", true), "{op}: {seen:?}");
    }
    assert!(has("stat", "pathlike.txt", true), "{seen:?}");
    assert!(has("stat", "keyword.txt", true), "{seen:?}");
    if cfg!(unix) {
        assert!(has("stat", "sub/dirfd.txt", true), "{seen:?}");
        assert!(has("readlink", "input-link", true), "{seen:?}");
        assert!(has("stat", "target/changed.txt", true), "{seen:?}");
    }
    assert!(
        seen.iter()
            .any(|e| e["t"] == "file" && e["op"] == "readdir"),
        "{seen:?}"
    );
    assert!(has("readdir", "missing-directory", false), "{seen:?}");
    assert!(!has("open", "write-only.txt", true), "{seen:?}");
    assert!(!has("open", "truncate-only.txt", true), "{seen:?}");
    assert!(!has("open", "append-only.txt", true), "{seen:?}");
    assert!(!has("open", "create-only.txt", true), "{seen:?}");
}

#[cfg(debug_assertions)]
#[test]
fn python_environment_get_has_enumeration_and_spawn() {
    let Some(python) = python() else { return };
    let fixture = ShimFixture::new("python-environ");
    fixture.write(
        "spawn.py",
        r#"import os, subprocess, sys
name = 'GITHUB_' + 'STOOP_PROBE'
assert name not in os.environ
assert os.environ.get(name) is None
subprocess.check_call([sys.executable, '-c', 'pass'], env=os.environ)
if os.name == 'nt':
    subprocess.check_call('exit 0', shell=True, env=os.environ)
"#,
    );
    let argv = [python.to_str().unwrap(), "spawn.py"];
    let seen = events(
        &fixture,
        &argv,
        &[("GITHUB_STOOP_SPAWN_SENTINEL", "private")],
    );
    for op in ["get", "has"] {
        assert!(
            seen.iter()
                .any(|e| e["t"] == "env" && e["op"] == op && e["name"] == "GITHUB_STOOP_PROBE"),
            "{seen:?}"
        );
    }
    assert!(
        !seen.iter().any(|e| e["t"] == "env" && e["op"] == "enum"),
        "{seen:?}"
    );
    assert!(
        !seen
            .iter()
            .any(|e| e["name"] == "GITHUB_STOOP_SPAWN_SENTINEL"),
        "{seen:?}"
    );
    if cfg!(windows) {
        assert!(
            seen.iter()
                .any(|e| e["name"] == "ComSpec" && e["op"] == "get"),
            "{seen:?}"
        );
    }
    fixture.write("enumerate.py", "import os\nos.environ.copy()\n");
    let seen = events(&fixture, &[python.to_str().unwrap(), "enumerate.py"], &[]);
    assert!(
        seen.iter().any(|e| e["t"] == "env" && e["op"] == "enum"),
        "{seen:?}"
    );
}

#[cfg(all(debug_assertions, unix))]
#[test]
fn python_environment_bytes_and_non_utf8_paths_are_encoded() {
    let Some(python) = python() else { return };
    let fixture = ShimFixture::new("python-bytes");
    fixture.write(
        "main.py",
        r#"import os
os.environb.get(b'GITHUB_\xff')
name = b'bad-\xff.txt'
try: open(name, 'rb')
except OSError: pass
"#,
    );
    let seen = events(&fixture, &[python.to_str().unwrap(), "main.py"], &[]);
    assert!(
        seen.iter()
            .any(|e| e["t"] == "env" && e["namex"] == "4749544855425fff"),
        "{seen:?}"
    );
    assert!(
        seen.iter().any(|e| e["t"] == "file"
            && e["op"] == "open"
            && e["px"]
                .as_str()
                .is_some_and(|p| p.ends_with("6261642dff2e747874"))),
        "{seen:?}"
    );
}

#[cfg(all(debug_assertions, unix))]
#[test]
fn python_read_recorded_and_dynamic_environment_is_additive() {
    if !tracer() {
        return;
    }
    let Some(python) = python() else { return };
    let fixture = ShimFixture::new("python-record");
    fixture.write("input.txt", "read me");
    fixture.write("main.py", "import os\nprint(open('input.txt').read())\nprint(os.environ.get('GITHUB_' + 'STOOP_E2E', 'unset'))\n");
    let argv = [python.to_str().unwrap(), "main.py"];
    let seen = events(&fixture, &argv, &[("GITHUB_STOOP_E2E", "1")]);
    assert!(seen.iter().any(|e| e["op"] == "open" && e["p"].as_str().is_some_and(|p| p.ends_with("input.txt"))), "{seen:?}");
    let text = success(&fixture.run(
        &argv,
        &[("STOOP_SHIMS", "python"), ("GITHUB_STOOP_E2E", "1")],
    ));
    println!("SPEC_E2E_STEP_1:\n{text}");
    assert!(text.contains("stoop: recorded"), "{text}");
    let why = fixture.explain(
        &argv,
        &[("STOOP_SHIMS", "python"), ("GITHUB_STOOP_E2E", "2")],
    );
    assert!(
        why.contains("would run")
            && why.contains("GITHUB_STOOP_E2E")
            && why.contains("read through the python hook"),
        "{why}"
    );
    println!("SPEC_E2E_STEP_2:\n{why}");
    fixture.write("input.txt", "changed");
    let why = fixture.explain(
        &argv,
        &[("STOOP_SHIMS", "python"), ("GITHUB_STOOP_E2E", "1")],
    );
    assert!(why.contains("input.txt"), "{why}");

    let off = ShimFixture::new("python-env-off");
    off.write("input.txt", "read me");
    off.write("main.py", "import os\nprint(open('input.txt').read())\nprint(os.environ.get('GITHUB_' + 'STOOP_E2E', 'unset'))\n");
    let text = success(&off.run(&argv, &[("STOOP_SHIMS", "0"), ("GITHUB_STOOP_E2E", "1")]));
    assert!(text.contains("stoop: recorded"), "{text}");
    let why = off.explain(&argv, &[("STOOP_SHIMS", "0"), ("GITHUB_STOOP_E2E", "2")]);
    assert!(why.contains("stoop: skip"), "{why}");
    println!("SPEC_E2E_STEP_3:\n{why}");
}

#[cfg(all(debug_assertions, unix, feature = "fault-injection"))]
#[test]
fn python_tracer_miss_refuses_only_with_hook_enabled() {
    if !tracer() {
        return;
    }
    let Some(python) = python() else { return };
    for (name, mode) in [("python-drop", "python"), ("python-drop-off", "0")] {
        let fixture = ShimFixture::new(name);
        fixture.write("input.txt", "input");
        fixture.write("main.py", "print(open('input.txt').read())\n");
        let input = fixture.root.join("input.txt");
        let text = success(&fixture.run(
            &[python.to_str().unwrap(), "main.py"],
            &[
                ("STOOP_SHIMS", mode),
                ("STOOP_TEST_TRACE_DROP", input.to_str().unwrap()),
            ],
        ));
        if mode == "python" {
            assert!(
                text.contains("not recorded") && text.contains("python hook saw open"),
                "{text}"
            );
        } else {
            assert!(text.contains("stoop: recorded"), "{text}");
        }
    }
}

#[cfg(all(debug_assertions, unix))]
#[test]
fn python_ctypes_bypass_is_covered_by_the_tracer() {
    if !tracer() {
        return;
    }
    let Some(python) = python() else { return };
    let fixture = ShimFixture::new("python-ctypes");
    fixture.write("input.txt", "input");
    fixture.write("main.py", "import ctypes, os\nfd = ctypes.CDLL(None).open(b'input.txt', os.O_RDONLY)\nassert os.read(fd, 32) == b'input'\nos.close(fd)\n");
    let argv = [python.to_str().unwrap(), "main.py"];
    let seen = events(&fixture, &argv, &[]);
    assert!(
        !seen
            .iter()
            .any(|e| e["t"] == "file" && e["p"].as_str().is_some_and(|p| p.ends_with("input.txt"))),
        "{seen:?}"
    );
    let text = success(&fixture.run(&argv, &[("STOOP_SHIMS", "python")]));
    assert!(text.contains("stoop: recorded"), "{text}");
    fixture.write("input.txt", "changed");
    let why = fixture.explain(&argv, &[("STOOP_SHIMS", "python")]);
    assert!(why.contains("input.txt"), "{why}");
}

#[cfg(debug_assertions)]
fn installed_archive(fixture: &ShimFixture, python: &Path) -> PathBuf {
    let argv = [python.to_str().unwrap(), "-c", "pass"];
    let seen = events(fixture, &argv, &[]);
    assert!(seen.iter().any(|e| e["t"] == "hello"), "{seen:?}");
    std::fs::read_dir(&fixture.home)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path().join("python/stoop.zip"))
        .find(|path| path.is_file())
        .expect("installed Python ZIP")
}

#[cfg(debug_assertions)]
fn direct(
    python: &Path,
    root: &Path,
    path: Option<&std::ffi::OsStr>,
    events: Option<&Path>,
    token: Option<&str>,
    fault: Option<&str>,
) -> Output {
    let mut command = Command::new(python);
    command.current_dir(root).args(["main.py"]);
    for name in [
        "PYTHONPATH",
        "STOOP_SHIM_EVENTS",
        "STOOP_SHIM_RUN",
        "STOOP_SHIM_FAULT",
    ] {
        command.env_remove(name);
    }
    if let Some(path) = path {
        command.env("PYTHONPATH", path);
    }
    if let Some(events) = events {
        command.env("STOOP_SHIM_EVENTS", events);
    }
    if let Some(token) = token {
        command.env("STOOP_SHIM_RUN", token);
    }
    if let Some(fault) = fault {
        command.env("STOOP_SHIM_FAULT", fault);
    }
    command.output().expect("run CPython directly")
}

#[cfg(debug_assertions)]
fn private_dir(path: &Path) {
    std::fs::create_dir(path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}

#[cfg(debug_assertions)]
#[test]
fn python_chains_sitecustomize_preserves_pythonpath_and_install() {
    let Some(python) = python() else { return };
    let fixture = ShimFixture::new("python-user-site");
    let archive = installed_archive(&fixture, &python);
    fixture.write(
        "user/sitecustomize.py",
        "import os\nos.environ['USER_SITE_CHAINED'] = 'yes'\n",
    );
    fixture.write("user/local_helper.py", "VALUE = 'helper loaded'\n");
    fixture.write("main.py", "import os, sys, local_helper, subprocess\nsubprocess.check_call([sys.executable, '-c', \"import os, local_helper; print('child', os.environ['USER_SITE_CHAINED'], local_helper.VALUE)\"])\nprint(os.environ['USER_SITE_CHAINED'])\nprint(local_helper.VALUE)\nprint(any(p.endswith('stoop.zip') for p in sys.path))\n");
    let user = fixture.root.join("user");
    let user_path = user.as_os_str();
    let chained = std::env::join_paths([archive.as_path(), user.as_path()]).unwrap();
    let event_dir = fixture.root.join("events");
    private_dir(&event_dir);
    let before = std::fs::read(&archive).unwrap();
    let baseline = direct(&python, &fixture.root, Some(user_path), None, None, None);
    let hooked = direct(
        &python,
        &fixture.root,
        Some(&chained),
        Some(&event_dir),
        Some("run"),
        None,
    );
    assert_eq!(baseline.status.code(), hooked.status.code());
    assert_eq!(baseline.stdout, hooked.stdout, "{}", output_text(&hooked));
    assert_eq!(baseline.stderr, hooked.stderr);
    assert_eq!(
        String::from_utf8_lossy(&hooked.stdout)
            .lines()
            .collect::<Vec<_>>(),
        ["child yes helper loaded", "yes", "helper loaded", "False"]
    );
    assert_eq!(std::fs::read(&archive).unwrap(), before);
    let entries: Vec<_> = std::fs::read_dir(archive.parent().unwrap())
        .unwrap()
        .collect();
    assert_eq!(entries.len(), 1, "hook wrote beside the install ZIP");
}

#[cfg(debug_assertions)]
#[test]
fn python_transparent_and_inert_for_invalid_launches() {
    let Some(python) = python() else { return };
    let fixture = ShimFixture::new("python-inert");
    let archive = installed_archive(&fixture, &python);
    fixture.write(
        "main.py",
        "import os, sys\ntry: open('missing', 'r')\nexcept OSError as exc: print(type(exc).__name__, exc.errno)\nprint(os.environ.get('GITHUB_' + 'STOOP_PROBE', 'unset'))\nprint('stderr-marker', file=sys.stderr)\nsys.exit(7)\n",
    );
    let baseline = direct(&python, &fixture.root, None, None, None, None);
    let valid = fixture.root.join("valid");
    private_dir(&valid);
    let missing = fixture.root.join("absent");
    let unsafe_dir = fixture.root.join("unsafe");
    private_dir(&unsafe_dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&unsafe_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    for (dir, token, fault) in [
        (None, None, None),
        (Some(missing.as_path()), Some("run"), None),
        (Some(valid.as_path()), None, None),
        (Some(valid.as_path()), Some("run"), None),
        (Some(valid.as_path()), Some("run"), Some("python")),
    ] {
        let hooked = direct(
            &python,
            &fixture.root,
            Some(archive.as_os_str()),
            dir,
            token,
            fault,
        );
        assert_eq!(baseline.status.code(), hooked.status.code());
        assert_eq!(baseline.stdout, hooked.stdout, "{}", output_text(&hooked));
        assert_eq!(baseline.stderr, hooked.stderr, "{}", output_text(&hooked));
    }
    #[cfg(unix)]
    {
        let hooked = direct(
            &python,
            &fixture.root,
            Some(archive.as_os_str()),
            Some(&unsafe_dir),
            Some("run"),
            None,
        );
        assert_eq!(baseline.stdout, hooked.stdout);
        assert_eq!(baseline.stderr, hooked.stderr);
        assert_eq!(std::fs::read_dir(&unsafe_dir).unwrap().count(), 0);
    }
    assert!(!missing.exists());
}

#[cfg(debug_assertions)]
#[test]
fn python_invalid_launch_does_not_import_hook() {
    let Some(python) = python() else { return };
    let fixture = ShimFixture::new("python-inert-import");
    let archive = installed_archive(&fixture, &python);
    fixture.write(
        "main.py",
        "import sys\nprint('_stoop_hook' in sys.modules)\n",
    );
    let valid = fixture.root.join("valid");
    private_dir(&valid);
    let missing = fixture.root.join("missing");
    for (dir, token) in [
        (None, None),
        (Some(missing.as_path()), Some("run")),
        (Some(valid.as_path()), None),
    ] {
        let result = direct(
            &python,
            &fixture.root,
            Some(archive.as_os_str()),
            dir,
            token,
            None,
        );
        assert_eq!(result.status.code(), Some(0), "{}", output_text(&result));
        assert_eq!(
            String::from_utf8_lossy(&result.stdout)
                .lines()
                .collect::<Vec<_>>(),
            ["False"]
        );
        assert!(result.stderr.is_empty(), "{}", output_text(&result));
    }
    assert_eq!(std::fs::read_dir(valid).unwrap().count(), 0);
}

#[cfg(debug_assertions)]
#[test]
fn python_injected_fault_emits_a_fault_record() {
    let Some(python) = python() else { return };
    let fixture = ShimFixture::new("python-fault");
    fixture.write("main.py", "print('program still runs')\n");
    let seen = events(
        &fixture,
        &[python.to_str().unwrap(), "main.py"],
        &[("STOOP_SHIM_FAULT", "python")],
    );
    assert!(
        seen.iter()
            .any(|e| e["t"] == "fault" && e["why"] == "injected python hook failure"),
        "{seen:?}"
    );
    #[cfg(unix)]
    if tracer() {
        let result = success(&fixture.run(
            &[python.to_str().unwrap(), "main.py"],
            &[("STOOP_SHIMS", "python"), ("STOOP_SHIM_FAULT", "python")],
        ));
        assert!(
            result.contains("program still runs")
                && result.contains("not recorded")
                && result.contains("injected python hook failure"),
            "{result}"
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn python_virtualenv_keeps_the_hook() {
    let Some(python) = python() else { return };
    let fixture = ShimFixture::new("python-venv");
    let venv = fixture.root.join("venv");
    let setup = Command::new(&python)
        .args(["-m", "venv", "--without-pip"])
        .arg(&venv)
        .output()
        .unwrap();
    assert!(setup.status.success(), "{}", output_text(&setup));
    let vpython = if cfg!(windows) {
        venv.join("Scripts/python.exe")
    } else {
        venv.join("bin/python")
    };
    fixture.write(
        "main.py",
        "import os\nos.environ.get('GITHUB_' + 'VENV_PROBE')\n",
    );
    let seen = events(&fixture, &[vpython.to_str().unwrap(), "main.py"], &[]);
    assert!(seen.iter().any(|e| e["t"] == "hello"), "{seen:?}");
    assert!(
        seen.iter().any(|e| e["name"] == "GITHUB_VENV_PROBE"),
        "{seen:?}"
    );
}

#[cfg(debug_assertions)]
#[test]
fn python_multiprocessing_uses_distinct_fork_and_spawn_streams() {
    let Some(python) = python() else { return };
    let fixture = ShimFixture::new("python-multiprocessing");
    fixture.write(
        "main.py",
        r#"import multiprocessing as mp, os, sys
def worker():
    os.environ.get('GITHUB_' + 'FORK_PROBE')
    print('child', os.getpid())
if __name__ == '__main__':
    method = sys.argv[1]
    process = mp.get_context(method).Process(target=worker)
    process.start()
    process.join()
    assert process.exitcode == 0
"#,
    );
    let mut methods = vec!["spawn"];
    if cfg!(unix) {
        methods.push("fork");
    }
    for method in methods {
        let seen = events(
            &fixture,
            &[python.to_str().unwrap(), "main.py", method],
            &[],
        );
        let pids: std::collections::HashSet<_> = seen
            .iter()
            .filter(|e| e["t"] == "hello" && e["rt"] == "python")
            .filter_map(|e| e["pid"].as_u64())
            .collect();
        assert!(pids.len() >= 2, "{method}: {seen:?}");
        assert!(
            seen.iter().any(|e| e["name"] == "GITHUB_FORK_PROBE"),
            "{method}: {seen:?}"
        );
        let streams = retained_streams(&fixture.home.join("runs"));
        assert!(
            streams
                .iter()
                .any(|stream| stream.iter().any(|e| e["name"] == "GITHUB_FORK_PROBE")),
            "{method}: child observation missing from its own stream"
        );
        assert!(
            !seen.iter().any(|e| e["t"] == "fault" || e["t"] == "lost"),
            "{method}: {seen:?}"
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn python_environment_limit_fails_closed() {
    let Some(python) = python() else { return };
    let fixture = ShimFixture::new("python-limit");
    fixture.write(
        "main.py",
        "import os\nfor n in range(4100): os.environ.get('STOOP_TEST_NAME_%d' % n)\n",
    );
    let seen = events(&fixture, &[python.to_str().unwrap(), "main.py"], &[]);
    assert!(seen.iter().any(|e| e["t"] == "lost"), "{seen:?}");
}

#[cfg(all(debug_assertions, unix))]
#[test]
fn python_pytest_records_and_ignores_new_runner_values() {
    if !tracer() {
        return;
    }
    let Some(python) = python() else { return };
    let available = Command::new(&python)
        .args(["-c", "import pytest"])
        .status()
        .unwrap()
        .success();
    if !available {
        assert!(
            std::env::var_os("STOOP_REQUIRE_SHIM_PYTHON").is_none(),
            "pytest is required for the Python shim"
        );
        eprintln!("pytest unavailable; skipping tool fixture");
        return;
    }
    let fixture = ShimFixture::new("python-pytest");
    fixture.write("input.txt", "sample input\n");
    fixture.write(
        "test_sample.py",
        include_str!("fixtures/shim/python/test_sample.py"),
    );
    let argv = [python.to_str().unwrap(), "-m", "pytest", "-q"];
    let initial = [
        ("STOOP_SHIMS", "python"),
        ("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1"),
        ("PYTEST_ADDOPTS", ""),
    ];
    let result = success(&fixture.run(&argv, &initial));
    assert!(
        result.contains("1 passed") && result.contains("stoop: recorded"),
        "{result}"
    );
    let changed = [
        ("STOOP_SHIMS", "python"),
        ("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1"),
        ("PYTEST_ADDOPTS", ""),
        ("GITHUB_RUN_ID", "new-run"),
        ("GITHUB_SHA", "new-sha"),
        ("RUNNER_TEMP", "/new/runner/temp"),
    ];
    let why = fixture.explain(&argv, &changed);
    assert!(why.contains("stoop: skip"), "{why}");
}

#[cfg(debug_assertions)]
#[test]
fn python_zip_is_stored_and_entry_parses_as_python_37() {
    let Some(python) = python() else { return };
    let fixture = ShimFixture::new("python-zip");
    let archive = installed_archive(&fixture, &python);
    let output = Command::new(python)
        .args([
            "-c",
            r#"import ast, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as archive:
    assert set(archive.namelist()) == {'sitecustomize.py', '_stoop_hook.py'}
    assert all(entry.compress_type == zipfile.ZIP_STORED for entry in archive.infolist())
    assert archive.testzip() is None
    ast.parse(archive.read('sitecustomize.py'), feature_version=(3, 7))
"#,
        ])
        .arg(archive)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
}

#[cfg(debug_assertions)]
#[test]
fn python_pytest_runs_with_hook_in_diagnostic_mode() {
    let Some(python) = python() else { return };
    let available = Command::new(&python)
        .args(["-c", "import pytest"])
        .output()
        .unwrap()
        .status
        .success();
    if !available {
        assert!(
            std::env::var_os("STOOP_REQUIRE_SHIM_PYTHON").is_none(),
            "pytest is required for the Python shim"
        );
        eprintln!("pytest unavailable; skipping diagnostic fixture");
        return;
    }
    let fixture = ShimFixture::new("python-pytest-diagnostic");
    fixture.write("input.txt", "sample input\n");
    fixture.write(
        "test_sample.py",
        include_str!("fixtures/shim/python/test_sample.py"),
    );
    let argv = [python.to_str().unwrap(), "-m", "pytest", "-q"];
    let seen = events(
        &fixture,
        &argv,
        &[
            ("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1"),
            ("PYTEST_ADDOPTS", ""),
            ("GITHUB_RUN_ID", "first-run"),
            ("GITHUB_SHA", "first-sha"),
            ("RUNNER_TEMP", "/first/runner/temp"),
        ],
    );
    assert!(
        seen.iter()
            .any(|e| e["t"] == "hello" && e["rt"] == "python"),
        "{seen:?}"
    );
    assert!(
        seen.iter()
            .any(|e| e["t"] == "file" && e["p"].as_str().is_some_and(|p| p.ends_with("input.txt"))),
        "{seen:?}"
    );
    assert!(
        !seen.iter().any(|e| e["t"] == "fault" || e["t"] == "lost"),
        "{seen:?}"
    );
    assert!(
        !seen.iter().any(|e| e["t"] == "env" && e["op"] == "enum"),
        "pytest enumerated the whole environment"
    );
    for name in ["GITHUB_RUN_ID", "GITHUB_SHA", "RUNNER_TEMP"] {
        assert!(
            !seen.iter().any(|e| e["t"] == "env" && e["name"] == name),
            "pytest read {name}"
        );
    }
}

#[cfg(unix)]
#[test]
#[ignore = "performance budget requires the recording tracer"]
fn python_budget() {
    if !tracer() {
        return;
    }
    let Some(python) = python() else { return };
    let fixture = ShimFixture::new("python-budget");
    std::fs::create_dir(fixture.root.join("inputs")).unwrap();
    for i in 0..10_000 {
        std::fs::write(fixture.root.join("inputs").join(i.to_string()), b"x").unwrap();
    }
    fixture.write(
        "benchmark.py",
        r#"import statistics, subprocess, sys, time
times = []
for _ in range(50):
    start = time.perf_counter()
    subprocess.run([sys.executable, '-c', 'pass'], check=True)
    times.append(time.perf_counter() - start)
print('STARTUP_MS=%.6f' % (statistics.median(times) * 1000))
start = time.perf_counter()
for n in range(10000):
    with open('inputs/%d' % n, 'rb') as stream: stream.read()
print('THROUGHPUT_MS=%.6f' % ((time.perf_counter() - start) * 1000))
"#,
    );
    let measure = |mode: &str| {
        let result = fixture.run(
            &[python.to_str().unwrap(), "benchmark.py", mode],
            &[("STOOP_SHIMS", mode)],
        );
        let text = success(&result);
        assert!(text.contains("stoop: recorded"), "{text}");
        let value = |prefix: &str| -> f64 {
            text.lines()
                .find_map(|line| line.strip_prefix(prefix))
                .expect("benchmark measurement")
                .parse()
                .unwrap()
        };
        (value("STARTUP_MS="), value("THROUGHPUT_MS="))
    };
    let (off_start, off_io) = measure("0");
    let (on_start, on_io) = measure("python");
    let startup = on_start - off_start;
    let ratio = on_io / off_io;
    eprintln!("python budget: baseline startup {off_start:.3} ms, hooked startup {on_start:.3} ms, overhead {startup:.3} ms; baseline I/O {off_io:.3} ms, hooked I/O {on_io:.3} ms, ratio {ratio:.3}");
    if startup > 20.0 || ratio > 1.15 {
        let doctor = Command::new(env!("CARGO_BIN_EXE_stoop"))
            .arg("doctor")
            .output()
            .unwrap();
        let text = output_text(&doctor);
        let defaults = text
            .lines()
            .find(|line| line.contains("runtime hooks enabled by default:"))
            .expect("doctor defaults");
        assert!(
            !defaults
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|id| id == "python"),
            "Python exceeds the budget but is enabled by default: {defaults}"
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn python_transparent_uncaught_exception_traceback() {
    let Some(python) = python() else { return };
    let fixture = ShimFixture::new("python-exception-traceback");
    let archive = installed_archive(&fixture, &python);
    fixture.write("main.py", "open('missing.txt')\n");
    let directory = fixture.root.join("events");
    private_dir(&directory);
    let baseline = direct(&python, &fixture.root, None, None, None, None);
    let hooked = direct(
        &python,
        &fixture.root,
        Some(archive.as_os_str()),
        Some(&directory),
        Some("run"),
        None,
    );
    assert_eq!(baseline.status.code(), hooked.status.code());
    assert_eq!(baseline.stdout, hooked.stdout);
    assert_eq!(baseline.stderr, hooked.stderr, "{}", output_text(&hooked));
}

#[cfg(debug_assertions)]
#[test]
fn python_transparent_caught_exception_tracebacks() {
    let Some(python) = python() else { return };
    let fixture = ShimFixture::new("python-caught-traceback");
    let archive = installed_archive(&fixture, &python);
    fixture.write(
        "main.py",
        r#"import os, traceback
class BadPath:
    def __fspath__(self): raise ValueError('bad path')
def run(fn):
    try: fn()
    except Exception: print(traceback.format_exc(), end='')
run(lambda: open('missing.txt'))
run(lambda: os.stat('missing.txt'))
run(lambda: os.stat(BadPath()))
run(lambda: os.environ['MISSING_STOOP_KEY'])
"#,
    );
    let directory = fixture.root.join("events");
    private_dir(&directory);
    let baseline = direct(&python, &fixture.root, None, None, None, None);
    let hooked = direct(
        &python,
        &fixture.root,
        Some(archive.as_os_str()),
        Some(&directory),
        Some("run"),
        None,
    );
    assert_eq!(baseline.status.code(), hooked.status.code());
    assert_eq!(
        baseline.stdout,
        hooked.stdout,
        "hooked:\n{}",
        output_text(&hooked)
    );
    assert_eq!(baseline.stderr, hooked.stderr);
}

#[cfg(debug_assertions)]
#[test]
fn python_import_failure_emits_fault_without_changing_output() {
    let Some(python) = python() else { return };
    let fixture = ShimFixture::new("python-import-failure");
    let archive = installed_archive(&fixture, &python);
    fixture.write("main.py", "print('program still runs')\n");
    fixture.write(
        "user/json.py",
        "raise ImportError('fixture import failure')\n",
    );
    let user = fixture.root.join("user");
    let chained = std::env::join_paths([archive.as_path(), user.as_path()]).unwrap();
    let directory = fixture.root.join("events");
    private_dir(&directory);
    let result = direct(
        &python,
        &fixture.root,
        Some(&chained),
        Some(&directory),
        Some("0123456789abcdef0123456789abcdef"),
        None,
    );
    assert_eq!(result.status.code(), Some(0), "{}", output_text(&result));
    assert_eq!(
        String::from_utf8_lossy(&result.stdout)
            .lines()
            .collect::<Vec<_>>(),
        ["program still runs"]
    );
    assert!(result.stderr.is_empty(), "{}", output_text(&result));
    let files: Vec<_> = std::fs::read_dir(directory)
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(files.len(), 1);
    let text = std::fs::read_to_string(files[0].path()).unwrap();
    let records: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records.len(), 2, "{text}");
    assert_eq!(records[0]["t"], "hello");
    assert_eq!(records[1]["t"], "fault");
    assert_eq!(records[1]["why"], "hook import failed");
}

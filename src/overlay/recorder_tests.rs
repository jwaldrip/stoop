use super::Recorder;
use crate::ignore::Ignore;
use crate::overlay::{Host, Node};
use crate::trace::identity::{self, ReadHash, Seen};
use crate::trace::Trace;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(unix)]
use crate::overlay::host_unix::UnixHost as TestHost;
#[cfg(windows)]
use crate::overlay::host_windows::WindowsHost as TestHost;

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "stoop-recorder-parity-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(std::fs::canonicalize(path).unwrap())
    }

    fn host(&self) -> TestHost {
        TestHost::new(std::slice::from_ref(&self.0), []).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Copy)]
enum Action {
    Read,
    Write(u8),
    Stat,
}

fn record_sequence(actions: &[Action]) -> (Fixture, Trace, String) {
    let fixture = Fixture::new();
    let path = fixture.0.join("counter");
    std::fs::write(&path, b"0").unwrap();
    let prior = crate::input::identify(&path, true, false).unwrap();
    let host = fixture.host();
    let (file, _) = host.lookup(host.root(0), OsStr::new("counter")).unwrap();
    let mut expected = b'0';
    for action in actions {
        match *action {
            Action::Read => {
                let mut bytes = [0];
                let (count, _) = host.read(file, 0, &mut bytes).unwrap();
                assert_eq!((count, bytes), (1, [expected]));
            }
            Action::Write(byte) => {
                host.write(file, 0, &[byte]).unwrap();
                expected = byte;
            }
            Action::Stat => {
                host.getattr(file).unwrap();
            }
        }
    }
    assert_eq!(std::fs::read(path).unwrap(), [expected]);
    let trace = host.finish();
    assert!(trace.unsound.is_empty(), "{:?}", trace.unsound);
    assert_eq!(trace.priors.get("counter"), Some(&prior));
    (fixture, trace, prior)
}

fn assemble(fixture: &Fixture, trace: &Trace) -> crate::run::Assembled {
    crate::run::assemble(&fixture.0, &fixture.0, trace, &Ignore::new(&[], None, &[])).unwrap()
}

#[test]
fn read_then_different_write_binds_prior_as_input() {
    let (fixture, trace, prior) = record_sequence(&[Action::Read, Action::Write(b'1')]);
    assert!(trace.bound_priors.contains("counter"));
    let proof = assemble(&fixture, &trace);
    assert!(proof
        .inputs
        .iter()
        .any(|input| input.path == "counter" && input.id == prior));
    assert!(proof
        .outputs
        .iter()
        .any(|output| output.path == "counter" && output.id != prior));
}

#[test]
fn read_then_identical_write_keeps_output_without_prior_input() {
    let (fixture, trace, prior) = record_sequence(&[Action::Read, Action::Write(b'0')]);
    assert!(trace.bound_priors.contains("counter"));
    let proof = assemble(&fixture, &trace);
    assert!(!proof.inputs.iter().any(|input| input.path == "counter"));
    assert!(proof
        .outputs
        .iter()
        .any(|output| output.path == "counter" && output.id == prior));
}

#[test]
fn write_without_read_does_not_bind_prior() {
    let (fixture, trace, _) = record_sequence(&[Action::Write(b'1')]);
    assert!(!trace.bound_priors.contains("counter"));
    assert!(!assemble(&fixture, &trace)
        .inputs
        .iter()
        .any(|input| input.path == "counter"));
}

#[test]
fn read_after_first_write_never_binds_a_later_write() {
    let (fixture, trace, _) =
        record_sequence(&[Action::Write(b'1'), Action::Read, Action::Write(b'2')]);
    assert!(trace.touched[&fixture.0.join("counter")].content);
    assert!(!trace.bound_priors.contains("counter"));
    assert!(!assemble(&fixture, &trace)
        .inputs
        .iter()
        .any(|input| input.path == "counter"));
}

#[test]
fn stat_then_write_does_not_bind_prior() {
    let (fixture, trace, _) = record_sequence(&[Action::Stat, Action::Write(b'1')]);
    assert!(!trace.touched[&fixture.0.join("counter")].content);
    assert!(!trace.bound_priors.contains("counter"));
    assert!(!assemble(&fixture, &trace)
        .inputs
        .iter()
        .any(|input| input.path == "counter"));
}

#[test]
fn no_prior_or_outside_root_cannot_bind() {
    let fixture = Fixture::new();
    let inside = fixture.0.join("inside");
    let outside = fixture.0.parent().unwrap().join("outside");
    let recorder = Recorder::new(fixture.0.clone());
    recorder.touch(&inside, Seen::Absent, true);
    recorder.change(&inside, None, None, None, false);
    recorder.change(&inside, Some("a".into()), None, None, false);
    recorder.touch(&outside, Seen::Absent, true);
    recorder.change(&outside, Some("a".into()), None, None, false);
    let trace = recorder.finish();
    assert!(trace.bound_priors.is_empty());
    assert!(!trace.priors.contains_key("outside"));
}

fn fault_switch_case(test_name: &str, should_bind: bool) {
    const CHILD: &str = "STOOP_TEST_BOUND_PRIORS_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let (fixture, trace, prior) = record_sequence(&[Action::Read, Action::Write(b'1')]);
        assert_eq!(trace.bound_priors.contains("counter"), should_bind);
        let proof = assemble(&fixture, &trace);
        assert_eq!(
            proof
                .inputs
                .iter()
                .any(|input| input.path == "counter" && input.id == prior),
            should_bind
        );
        return;
    }
    let result = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test_name])
        .env(CHILD, "1")
        .env("STOOP_TEST_NO_BOUND_PRIORS", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        result.status.success() && stdout.contains("1 passed"),
        "stdout: {stdout}\nstderr: {stderr}"
    );
}

#[cfg(feature = "fault-injection")]
#[test]
fn fault_injection_disables_bound_priors() {
    fault_switch_case(
        "overlay::recorder::recorder_tests::fault_injection_disables_bound_priors",
        false,
    );
}

#[cfg(not(feature = "fault-injection"))]
#[test]
fn fault_switch_is_inert_without_feature() {
    fault_switch_case(
        "overlay::recorder::recorder_tests::fault_switch_is_inert_without_feature",
        true,
    );
}

fn populate_environment_fixture(root: &Path) {
    std::fs::create_dir(root.join("env")).unwrap();
    std::fs::create_dir(root.join("bin")).unwrap();
    std::fs::create_dir(root.join("other")).unwrap();
    for name in [
        "bin/env",
        "bin/printenv",
        "bin/EnV.ExE",
        "bin/PrInTeNv.ExE",
        "other/env",
    ] {
        std::fs::write(root.join(name), b"program").unwrap();
    }
}

fn environment_cases() -> Vec<(&'static str, bool)> {
    vec![
        ("env", false),
        ("bin/env", true),
        ("bin/printenv", true),
        ("bin/EnV.ExE", cfg!(windows)),
        ("bin/PrInTeNv.ExE", cfg!(windows)),
        ("other/env", false),
    ]
}

#[test]
fn injected_path_directories_match_canonical_program_parents() {
    let fixture = Fixture::new();
    populate_environment_fixture(&fixture.0);
    for (name, expected) in environment_cases() {
        let recorder = Recorder::with_path_dirs(
            fixture.0.clone(),
            [fixture.0.clone(), fixture.0.join("bin/.")],
        );
        let path = fixture.0.join(name);
        let metadata = std::fs::metadata(&path).unwrap();
        let seen = if metadata.is_dir() {
            Seen::Dir(identity::dir_stat(&metadata))
        } else {
            Seen::File(identity::file_stat(&metadata), ReadHash::NotNeeded)
        };
        recorder.touch(&path, seen, false);
        assert_eq!(recorder.finish().reads_full_environment, expected, "{name}");
    }
}

fn lookup_path(host: &TestHost, name: &str) -> Node {
    let mut node = host.root(0);
    for part in Path::new(name).components() {
        node = host.lookup(node, part.as_os_str()).unwrap().0;
    }
    node
}

#[test]
fn host_uses_captured_path_for_environment_detection() {
    const CHILD: &str = "STOOP_TEST_ENV_PATH_DIR";
    if let Some(root) = std::env::var_os(CHILD) {
        let root = PathBuf::from(root);
        for (name, expected) in environment_cases() {
            let host = TestHost::new(std::slice::from_ref(&root), []).unwrap();
            lookup_path(&host, name);
            assert_eq!(host.finish().reads_full_environment, expected, "{name}");
        }
        return;
    }
    let fixture = Fixture::new();
    populate_environment_fixture(&fixture.0);
    let path = std::env::join_paths([fixture.0.clone(), fixture.0.join("bin/.")]).unwrap();
    let result = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "overlay::recorder::recorder_tests::host_uses_captured_path_for_environment_detection",
        ])
        .env(CHILD, &fixture.0)
        .env("PATH", path)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        result.status.success() && stdout.contains("1 passed"),
        "stdout: {stdout}\nstderr: {stderr}"
    );
}

#[test]
fn own_child_creation_before_directory_setattr_is_not_a_veto() {
    let fixture = Fixture::new();
    std::fs::create_dir(fixture.0.join("dir")).unwrap();
    let host = fixture.host();
    let dir = lookup_path(&host, "dir");
    host.list(dir, false).unwrap();
    host.create(
        dir,
        OsStr::new("child"),
        crate::overlay::NewKind::File { mode: 0o600 },
        true,
    )
    .unwrap();
    host.setattr(
        dir,
        &crate::overlay::SetAttr {
            mode: Some(0o700),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(host.finish().unsound.is_empty());
}

#[test]
fn own_child_removal_before_directory_removal_is_not_a_veto() {
    let fixture = Fixture::new();
    std::fs::create_dir(fixture.0.join("dir")).unwrap();
    std::fs::write(fixture.0.join("dir/child"), b"child").unwrap();
    let host = fixture.host();
    let root = host.root(0);
    let dir = lookup_path(&host, "dir");
    host.list(dir, false).unwrap();
    host.remove(dir, OsStr::new("child"), false).unwrap();
    host.remove(root, OsStr::new("dir"), true).unwrap();
    assert!(host.finish().unsound.is_empty());
}

#[test]
fn external_file_change_before_host_write_is_a_veto() {
    let fixture = Fixture::new();
    let path = fixture.0.join("file");
    std::fs::write(&path, b"original").unwrap();
    let host = fixture.host();
    let file = lookup_path(&host, "file");
    let mut bytes = [0; 16];
    host.read(file, 0, &mut bytes).unwrap();
    std::fs::write(&path, b"outside change").unwrap();
    host.write(file, 0, b"inside").unwrap();
    let trace = host.finish();
    assert!(
        trace
            .unsound
            .iter()
            .any(|reason| reason.starts_with("overlay input changed before write:")),
        "{:?}",
        trace.unsound
    );
}

#[test]
fn external_child_creation_before_directory_setattr_is_a_veto() {
    let fixture = Fixture::new();
    let path = fixture.0.join("dir");
    std::fs::create_dir(&path).unwrap();
    let host = fixture.host();
    let dir = lookup_path(&host, "dir");
    host.list(dir, false).unwrap();
    std::fs::write(path.join("outside"), b"outside").unwrap();
    host.setattr(
        dir,
        &crate::overlay::SetAttr {
            mode: Some(0o700),
            ..Default::default()
        },
    )
    .unwrap();
    let trace = host.finish();
    assert!(
        trace
            .unsound
            .iter()
            .any(|reason| reason.starts_with("overlay input changed before write:")),
        "{:?}",
        trace.unsound
    );
}

#[test]
fn ignored_writes_and_removals_do_not_capture_priors_or_outputs() {
    let fixture = Fixture::new();
    for dir in ["ignored", "launch-only"] {
        std::fs::create_dir(fixture.0.join(dir)).unwrap();
        std::fs::write(fixture.0.join(dir).join("report"), b"previous").unwrap();
    }
    let mut ignore = Ignore::from_text(Some("ignored"), &[], &[]);
    ignore.exclude_folder("launch-only");
    let host = fixture.host().with_ignore(&ignore);
    for dir in ["ignored", "launch-only"] {
        let file = lookup_path(&host, &format!("{dir}/report"));
        let mut bytes = [0; 8];
        host.read(file, 0, &mut bytes).unwrap();
        host.write(file, 0, b"updated").unwrap();
    }
    assert_eq!(host.prior_bytes_used(), 0);
    let dir = lookup_path(&host, "ignored");
    host.remove(dir, OsStr::new("report"), false).unwrap();
    let trace = host.finish();
    assert!(trace.unsound.is_empty(), "{:?}", trace.unsound);
    for key in ["ignored/report", "launch-only/report"] {
        let path = fixture.0.join(key);
        assert!(trace.written.contains(&path));
        assert!(trace.file_command_writes.contains(&path));
        assert!(!trace.keys.contains_key(&path));
        assert!(!trace.priors.contains_key(key));
        assert!(!trace.bound_priors.contains(key));
    }
    let proof = crate::run::assemble(&fixture.0, &fixture.0, &trace, &ignore).unwrap();
    assert!(!proof
        .outputs
        .iter()
        .any(|output| { output.path == "ignored/report" || output.path == "launch-only/report" }));
}

#[test]
fn nonignored_write_captures_prior_and_output() {
    let fixture = Fixture::new();
    let path = fixture.0.join("report");
    std::fs::write(&path, b"previous").unwrap();
    let prior = crate::input::identify(&path, true, false).unwrap();
    let ignore = Ignore::from_text(Some("other"), &[], &[]);
    let host = fixture.host().with_ignore(&ignore);
    let file = lookup_path(&host, "report");
    let mut bytes = [0; 8];
    host.read(file, 0, &mut bytes).unwrap();
    host.write(file, 0, b"updated").unwrap();
    assert_eq!(host.prior_bytes_used(), 8);
    let trace = host.finish();
    assert_eq!(trace.keys.get(&path).map(String::as_str), Some("report"));
    assert_eq!(trace.priors.get("report"), Some(&prior));
    assert!(trace.bound_priors.contains("report"));
    let proof = crate::run::assemble(&fixture.0, &fixture.0, &trace, &ignore).unwrap();
    assert!(proof.outputs.iter().any(|output| output.path == "report"));
}

#[test]
fn ignored_git_attribute_write_remains_in_the_mutation_footprint() {
    let fixture = Fixture::new();
    let path = fixture.0.join(".gitattributes");
    std::fs::write(&path, b"*.txt text\n").unwrap();
    let ignore = Ignore::from_text(Some(".gitattributes"), &[], &[]);
    let host = fixture.host().with_ignore(&ignore);
    let file = lookup_path(&host, ".gitattributes");
    host.write(file, 0, b"*.txt -text\n").unwrap();
    assert_eq!(host.prior_bytes_used(), 0);
    let trace = host.finish();
    assert!(trace.written.contains(&path));
    assert!(trace.file_command_writes.contains(&path));
    assert!(trace.footprint.entries.contains(&path));
    assert!(!trace.keys.contains_key(&path));
    assert!(!trace.priors.contains_key(".gitattributes"));
}

#[cfg(unix)]
#[test]
fn external_child_change_after_own_entry_change_is_not_distinguishable() {
    let fixture = Fixture::new();
    let path = fixture.0.join("dir");
    std::fs::create_dir(&path).unwrap();
    let host = fixture.host();
    let dir = lookup_path(&host, "dir");
    host.list(dir, false).unwrap();
    host.create(
        dir,
        OsStr::new("own"),
        crate::overlay::NewKind::File { mode: 0o600 },
        true,
    )
    .unwrap();
    std::fs::write(path.join("outside"), b"outside").unwrap();
    host.setattr(
        dir,
        &crate::overlay::SetAttr {
            mode: Some(0o700),
            ..Default::default()
        },
    )
    .unwrap();
    let trace = host.finish();
    assert!(trace.unsound.is_empty(), "{:?}", trace.unsound);
}

#[test]
fn directory_renames_are_unplannable_with_or_without_a_target() {
    let fixture = Fixture::new();
    for dir in ["nested/first", "nested/second", "nested/existing"] {
        std::fs::create_dir_all(fixture.0.join(dir)).unwrap();
    }
    std::fs::write(fixture.0.join("nested/first/file"), b"first").unwrap();
    std::fs::write(fixture.0.join("nested/second/file"), b"second").unwrap();
    let host = fixture.host();
    let dir = lookup_path(&host, "nested");
    host.rename(dir, OsStr::new("first"), dir, OsStr::new("moved"))
        .unwrap();
    host.rename(dir, OsStr::new("second"), dir, OsStr::new("existing"))
        .unwrap();
    let trace = host.finish();
    for reason in [
        "it renamed the directory nested/first to nested/moved",
        "it renamed the directory nested/second to nested/existing",
    ] {
        assert!(
            trace.unplannable.iter().any(|actual| actual == reason),
            "{:?}",
            trace.unplannable
        );
    }
}

#[test]
fn nonempty_directory_removal_is_unplannable() {
    let fixture = Fixture::new();
    std::fs::create_dir_all(fixture.0.join("nested/dir")).unwrap();
    std::fs::write(fixture.0.join("nested/dir/child"), b"child").unwrap();
    let host = fixture.host();
    let parent = lookup_path(&host, "nested");
    let error = host.remove(parent, OsStr::new("dir"), true).unwrap_err();
    #[cfg(unix)]
    assert!(matches!(
        error.raw_os_error(),
        Some(libc::ENOTEMPTY) | Some(libc::EEXIST)
    ));
    #[cfg(windows)]
    assert_eq!(error.raw_os_error(), Some(145));
    let trace = host.finish();
    assert!(
        trace
            .unplannable
            .iter()
            .any(|reason| reason == "it removed the non-empty directory nested/dir"),
        "{:?}",
        trace.unplannable
    );
}

#[test]
fn file_rename_and_empty_directory_removal_remain_plannable() {
    let fixture = Fixture::new();
    std::fs::write(fixture.0.join("source"), b"file").unwrap();
    std::fs::create_dir(fixture.0.join("empty")).unwrap();
    let host = fixture.host();
    let root = host.root(0);
    host.rename(root, OsStr::new("source"), root, OsStr::new("target"))
        .unwrap();
    host.remove(root, OsStr::new("empty"), true).unwrap();
    assert!(host.finish().unplannable.is_empty());
}

#[test]
fn cross_export_directory_rename_is_refused_and_unplannable() {
    let fixture = Fixture::new();
    let first = fixture.0.join("first");
    let second = fixture.0.join("second");
    std::fs::create_dir_all(first.join("source")).unwrap();
    std::fs::create_dir(&second).unwrap();
    let host = TestHost::new(&[first, second], []).unwrap();
    assert!(host
        .rename(
            host.root(0),
            OsStr::new("source"),
            host.root(1),
            OsStr::new("target")
        )
        .is_err());
    let trace = host.finish();
    assert!(
        trace
            .unplannable
            .iter()
            .any(|reason| reason.starts_with("it renamed the directory source to ")),
        "{:?}",
        trace.unplannable
    );
}

#[test]
fn listing_verification_detects_external_entries_with_unchanged_stat() {
    let root = PathBuf::from("/checkout");
    let path = root.join("dir");
    let stat = identity::DirSeen {
        dev: 1,
        ino: 2,
        mtime_ns: 3,
        ctime_ns: 4,
    };
    let seen = Seen::Dir(stat);
    let recorder = Recorder::new(root);
    recorder.touch(&path, seen.clone(), false);
    let mut original = identity::Names::new();
    original.insert(b"existing".as_slice().into());
    recorder.listing(&path, stat, original);
    assert!(recorder.needs_listing_verification(&path, &seen));
    recorder.verify_listing_before_change(
        &path,
        &seen,
        &[
            OsStr::new("existing").to_owned(),
            OsStr::new("outside").to_owned(),
        ],
    );
    assert!(recorder
        .finish()
        .unsound
        .iter()
        .any(|reason| reason.starts_with("overlay input changed before write:")));
}

#[test]
fn listing_verification_exempts_the_runs_own_entry_changes() {
    let root = PathBuf::from("/checkout");
    let path = root.join("dir");
    let stat = identity::DirSeen {
        dev: 1,
        ino: 2,
        mtime_ns: 3,
        ctime_ns: 4,
    };
    let seen = Seen::Dir(stat);
    let recorder = Recorder::new(root);
    recorder.touch(&path, seen.clone(), false);
    recorder.listing(&path, stat, identity::Names::new());
    recorder.change(
        &path.join("own"),
        Some("a".into()),
        None,
        Some((1, 2)),
        false,
    );
    assert!(!recorder.needs_listing_verification(&path, &seen));
    recorder.verify_listing_before_change(&path, &seen, &[OsStr::new("own").to_owned()]);
    assert!(recorder.finish().unsound.is_empty());
}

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
    let ignore = Ignore::from_text(Some("ignored"), &[], &["launch-only".into()]);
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
        mode: 0o755,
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
        mode: 0o755,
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

// Overlay review, inputs (stage 1). Each `review_` test states one reviewer finding and must fail on
// the base it was written against. Each `control_` test must pass there and keeps its check honest.

fn input_paths(inputs: &[crate::input::Input]) -> Vec<&str> {
    let mut paths: Vec<&str> = inputs.iter().map(|input| input.path.as_str()).collect();
    paths.sort_unstable();
    paths
}

#[test]
fn review_f3_empty_file_written_without_a_read_binds_its_prior() {
    let fixture = Fixture::new();
    let path = fixture.0.join("counter");
    std::fs::write(&path, b"").unwrap();
    let prior = crate::input::identify(&path, true, false).unwrap();
    let host = fixture.host();
    let (file, _) = host.lookup(host.root(0), OsStr::new("counter")).unwrap();
    host.write(file, 0, b"X").unwrap();
    let proof = assemble(&fixture, &host.finish());
    assert!(
        proof
            .inputs
            .iter()
            .any(|input| input.path == "counter" && input.id == prior),
        "the empty prior of a file written without a read is not an input: {:?}",
        input_paths(&proof.inputs)
    );
}

#[test]
fn control_f3_empty_file_read_then_written_binds_its_prior() {
    let fixture = Fixture::new();
    let path = fixture.0.join("counter");
    std::fs::write(&path, b"").unwrap();
    let prior = crate::input::identify(&path, true, false).unwrap();
    let host = fixture.host();
    let (file, _) = host.lookup(host.root(0), OsStr::new("counter")).unwrap();
    let mut bytes = [0; 1];
    assert_eq!(host.read(file, 0, &mut bytes).unwrap().0, 0);
    host.write(file, 0, b"X").unwrap();
    let proof = assemble(&fixture, &host.finish());
    assert!(
        proof
            .inputs
            .iter()
            .any(|input| input.path == "counter" && input.id == prior),
        "{:?}",
        input_paths(&proof.inputs)
    );
}

#[cfg(unix)]
#[test]
fn review_f2_file_replaced_then_read_through_its_open_descriptor() {
    let fixture = Fixture::new();
    let config = fixture.0.join("config");
    std::fs::write(&config, b"old").unwrap();
    let old = crate::input::identify(&config, true, false).unwrap();
    let host = fixture.host();
    let root = host.root(0);
    let (node, _) = host.lookup(root, OsStr::new("config")).unwrap();
    host.open(node, libc::O_RDONLY as u32).unwrap();
    let (tmp, _) = host
        .create(
            root,
            OsStr::new("tmp"),
            crate::overlay::NewKind::File { mode: 0o644 },
            false,
        )
        .unwrap();
    host.write(tmp, 0, b"new").unwrap();
    host.rename(root, OsStr::new("tmp"), root, OsStr::new("config"))
        .unwrap();
    let mut bytes = [0; 3];
    let (count, _) = host.read(node, 0, &mut bytes).unwrap();
    assert_eq!(
        &bytes[..count],
        b"old",
        "the open descriptor must still read the old bytes"
    );
    let trace = host.finish();
    match crate::run::assemble(&fixture.0, &fixture.0, &trace, &Ignore::new(&[], None, &[])) {
        Err(_) => {}
        Ok(proof) => assert!(
            proof
                .inputs
                .iter()
                .any(|input| input.path == "config" && input.id == old),
            "the old bytes were read after the replacement, but the proof neither refuses nor binds them: {:?}",
            input_paths(&proof.inputs)
        ),
    }
}

#[test]
fn control_e7_absent_name_in_the_checkout_is_an_input() {
    let fixture = Fixture::new();
    let host = fixture.host();
    assert!(host.lookup(host.root(0), OsStr::new("config")).is_err());
    let proof = assemble(&fixture, &host.finish());
    assert!(proof
        .inputs
        .iter()
        .any(|input| input.path == "config" && input.id == "a"));
}

#[test]
fn review_e5_env_named_program_read_outside_path_counts_as_a_dump() {
    let fixture = Fixture::new();
    let program = fixture.0.join("tools/printenv");
    std::fs::create_dir(fixture.0.join("tools")).unwrap();
    std::fs::write(&program, b"program").unwrap();
    let recorder = Recorder::with_path_dirs(fixture.0.clone(), [fixture.0.join("bin")]);
    let metadata = std::fs::metadata(&program).unwrap();
    let seen = Seen::File(identity::file_stat(&metadata), ReadHash::NotNeeded);
    recorder.touch(&program, seen, true);
    assert!(recorder.finish().reads_full_environment);
}

#[test]
fn control_e5_stat_of_env_named_program_outside_path_is_not_a_dump() {
    let fixture = Fixture::new();
    let program = fixture.0.join("tools/printenv");
    std::fs::create_dir(fixture.0.join("tools")).unwrap();
    std::fs::write(&program, b"program").unwrap();
    let recorder = Recorder::with_path_dirs(fixture.0.clone(), [fixture.0.join("bin")]);
    let metadata = std::fs::metadata(&program).unwrap();
    let seen = Seen::File(identity::file_stat(&metadata), ReadHash::NotNeeded);
    recorder.touch(&program, seen, false);
    assert!(!recorder.finish().reads_full_environment);
}

#[cfg(unix)]
#[test]
fn review_item8_readlink_records_the_link_and_not_its_target() {
    let fixture = Fixture::new();
    std::fs::write(fixture.0.join("target"), b"target").unwrap();
    std::os::unix::fs::symlink("target", fixture.0.join("link")).unwrap();
    let host = fixture.host();
    let (link, _) = host.lookup(host.root(0), OsStr::new("link")).unwrap();
    host.readlink(link).unwrap();
    let proof = assemble(&fixture, &host.finish());
    assert_eq!(
        input_paths(&proof.inputs),
        ["link"],
        "a readlink reads the link and never its target"
    );
}

#[cfg(unix)]
#[test]
fn control_item8_following_a_link_records_the_link_and_its_target() {
    let fixture = Fixture::new();
    std::fs::write(fixture.0.join("target"), b"target").unwrap();
    std::os::unix::fs::symlink("target", fixture.0.join("link")).unwrap();
    let host = fixture.host();
    let (link, _) = host.lookup(host.root(0), OsStr::new("link")).unwrap();
    host.readlink(link).unwrap();
    let (target, _) = host.lookup(host.root(0), OsStr::new("target")).unwrap();
    let mut bytes = [0; 6];
    host.read(target, 0, &mut bytes).unwrap();
    let proof = assemble(&fixture, &host.finish());
    assert_eq!(input_paths(&proof.inputs), ["link", "target"]);
}

#[test]
fn control_item8_a_run_that_touches_nothing_records_no_inputs() {
    let fixture = Fixture::new();
    std::fs::write(fixture.0.join("untouched"), b"bytes").unwrap();
    let proof = assemble(&fixture, &fixture.host().finish());
    assert!(proof.inputs.is_empty(), "{:?}", input_paths(&proof.inputs));
}

#[test]
fn control_e1_a_file_outside_the_project_is_not_an_input() {
    // Production gets the payload input from event_payload_input, not from the overlay. A file
    // read through a second observed root never counts.
    let fixture = Fixture::new();
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/test-tmp");
    std::fs::create_dir_all(&base).unwrap();
    let mut runner = Fixture(base.join(format!(
        "stoop-event-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )));
    std::fs::create_dir(&runner.0).unwrap();
    runner.0 = std::fs::canonicalize(&runner.0).unwrap();
    let payload = runner.0.join("event.json");
    std::fs::write(&payload, br#"{"sel":"a"}"#).unwrap();
    let host = TestHost::new(&[fixture.0.clone(), runner.0.clone()], []).unwrap();
    let (node, _) = host.lookup(host.root(1), OsStr::new("event.json")).unwrap();
    let mut bytes = [0; 64];
    host.read(node, 0, &mut bytes).unwrap();
    let proof = assemble(&fixture, &host.finish());
    assert!(proof.inputs.is_empty(), "{:?}", input_paths(&proof.inputs));
}

// Overlay review, owner item 1: a listed directory's identity counts only names git tracks in the
// checkout's index, and not names the ignore filter excludes. Every expected identity is built from
// `git ls-files` (or from `read_dir` outside a repository), never from the code under test.

#[cfg(unix)]
fn git_ok(root: &Path, args: &[&str]) {
    let output = Command::new("git")
        .current_dir(root)
        .env("HOME", root)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The names git tracks directly under `dir`, sorted. A subdirectory counts once, for any tracked
/// path below it.
#[cfg(unix)]
fn tracked_names(root: &Path, dir: &str) -> Vec<Vec<u8>> {
    let output = Command::new("git")
        .current_dir(root)
        .env("HOME", root)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["ls-files", "-z", "--cached", "--", dir])
        .output()
        .unwrap();
    assert!(output.status.success());
    let prefix = format!("{dir}/");
    let mut names: Vec<Vec<u8>> = output
        .stdout
        .split(|byte| *byte == 0)
        .filter_map(|path| path.strip_prefix(prefix.as_bytes()))
        .map(|rest| {
            rest.split(|byte| *byte == b'/')
                .next()
                .unwrap_or_default()
                .to_vec()
        })
        .collect();
    names.sort();
    names.dedup();
    names
}

#[cfg(unix)]
fn listing_id(mut names: Vec<Vec<u8>>) -> String {
    format!("dl:{}", crate::input::list_hash_of_names(&mut names))
}

/// The identity recorded for the listed directory `d`, from one names-only listing of it.
#[cfg(unix)]
fn recorded_listing(fixture: &Fixture, ignore: &Ignore) -> Option<String> {
    let host = fixture.host();
    let (dir, _) = host.lookup(host.root(0), OsStr::new("d")).unwrap();
    host.list(dir, false).unwrap();
    let proof = crate::run::assemble(&fixture.0, &fixture.0, &host.finish(), ignore).unwrap();
    proof
        .inputs
        .iter()
        .find(|input| input.path == "d")
        .map(|input| input.id.clone())
}

/// Marks `patterns` git-ignored in this checkout only, so their names stay out of Git's listing.
#[cfg(unix)]
fn git_ignore(root: &Path, patterns: &str) {
    std::fs::create_dir_all(root.join(".git/info")).unwrap();
    std::fs::write(root.join(".git/info/exclude"), format!("{patterns}\n")).unwrap();
}

/// A checkout with an empty directory `d` and an index, and no commit.
#[cfg(unix)]
fn checkout_with_listed_dir() -> Fixture {
    let fixture = Fixture::new();
    git_ok(&fixture.0, &["init", "-q"]);
    std::fs::create_dir(fixture.0.join("d")).unwrap();
    fixture
}

#[cfg(unix)]
#[test]
fn review_item1_git_ignored_file_is_not_part_of_a_listed_directory() {
    let fixture = checkout_with_listed_dir();
    git_ignore(&fixture.0, "d/b");
    std::fs::write(fixture.0.join("d/a"), b"tracked").unwrap();
    std::fs::write(fixture.0.join("d/b"), b"untracked").unwrap();
    git_ok(&fixture.0, &["add", "--", "d/a"]);
    let expected = listing_id(tracked_names(&fixture.0, "d"));
    let ignore = Ignore::new(&[], None, &[]);
    assert_eq!(
        recorded_listing(&fixture, &ignore).as_deref(),
        Some(expected.as_str())
    );
}

#[cfg(unix)]
#[test]
fn control_item1_tracked_file_is_the_listing() {
    let fixture = checkout_with_listed_dir();
    std::fs::write(fixture.0.join("d/a"), b"tracked").unwrap();
    git_ok(&fixture.0, &["add", "--", "d/a"]);
    let expected = listing_id(tracked_names(&fixture.0, "d"));
    let ignore = Ignore::new(&[], None, &[]);
    assert_eq!(
        recorded_listing(&fixture, &ignore).as_deref(),
        Some(expected.as_str())
    );
}

#[cfg(unix)]
#[test]
fn review_item1_ignored_name_is_not_part_of_a_listed_directory() {
    let fixture = checkout_with_listed_dir();
    std::fs::write(fixture.0.join("d/keep"), b"keep").unwrap();
    std::fs::write(fixture.0.join("d/build.log"), b"log").unwrap();
    git_ok(&fixture.0, &["add", "--", "d/keep", "d/build.log"]);
    let mut names = tracked_names(&fixture.0, "d");
    names.retain(|name| !name.ends_with(&b".log"[..]));
    let expected = listing_id(names);
    let ignore = Ignore::new(&["*.log".to_owned()], None, &[]);
    assert_eq!(
        recorded_listing(&fixture, &ignore).as_deref(),
        Some(expected.as_str())
    );
}

#[cfg(unix)]
#[test]
fn control_item1_subdirectory_with_a_tracked_path_is_a_name() {
    let fixture = checkout_with_listed_dir();
    std::fs::create_dir_all(fixture.0.join("d/sub")).unwrap();
    std::fs::write(fixture.0.join("d/sub/x"), b"x").unwrap();
    git_ok(&fixture.0, &["add", "--", "d/sub/x"]);
    let expected = listing_id(tracked_names(&fixture.0, "d"));
    let ignore = Ignore::new(&[], None, &[]);
    assert_eq!(
        recorded_listing(&fixture, &ignore).as_deref(),
        Some(expected.as_str())
    );
}

#[cfg(unix)]
#[test]
fn review_item1_git_ignored_subdirectory_is_not_a_name() {
    let fixture = checkout_with_listed_dir();
    git_ignore(&fixture.0, "d/other/");
    std::fs::create_dir_all(fixture.0.join("d/sub")).unwrap();
    std::fs::write(fixture.0.join("d/sub/x"), b"x").unwrap();
    std::fs::create_dir_all(fixture.0.join("d/other")).unwrap();
    std::fs::write(fixture.0.join("d/other/y"), b"y").unwrap();
    git_ok(&fixture.0, &["add", "--", "d/sub/x"]);
    let expected = listing_id(tracked_names(&fixture.0, "d"));
    let ignore = Ignore::new(&[], None, &[]);
    assert_eq!(
        recorded_listing(&fixture, &ignore).as_deref(),
        Some(expected.as_str())
    );
}

#[cfg(unix)]
#[test]
fn control_item1_staged_name_counts_without_a_commit() {
    // No commit exists, so only the index can name this file.
    let fixture = checkout_with_listed_dir();
    std::fs::write(fixture.0.join("d/new"), b"staged").unwrap();
    git_ok(&fixture.0, &["add", "--", "d/new"]);
    let expected = listing_id(tracked_names(&fixture.0, "d"));
    let ignore = Ignore::new(&[], None, &[]);
    assert_eq!(
        recorded_listing(&fixture, &ignore).as_deref(),
        Some(expected.as_str())
    );
}

#[cfg(unix)]
#[test]
fn control_item1_listing_outside_a_repository_keeps_every_name() {
    let fixture = Fixture::new();
    std::fs::create_dir(fixture.0.join("d")).unwrap();
    std::fs::write(fixture.0.join("d/a"), b"a").unwrap();
    std::fs::write(fixture.0.join("d/b"), b"b").unwrap();
    let expected = listing_id(vec![b"a".to_vec(), b"b".to_vec()]);
    let ignore = Ignore::new(&[], None, &[]);
    assert_eq!(
        recorded_listing(&fixture, &ignore).as_deref(),
        Some(expected.as_str())
    );
}

// Overlay review, R1: the identity recording stores for a listed directory must be the identity verify
// computes for the same directory. A git-ignored name never changes it; a tracked name and an
// untracked one that Git does not ignore do.
#[cfg(unix)]
#[test]
fn review_r1_round_trip_ignored_name_keeps_the_listing_and_counted_names_change_it() {
    let fixture = checkout_with_listed_dir();
    git_ignore(&fixture.0, "d/b");
    std::fs::write(fixture.0.join("d/a"), b"tracked").unwrap();
    git_ok(&fixture.0, &["add", "--", "d/a"]);
    let ignore = Ignore::new(&[], None, &[]);
    let id = recorded_listing(&fixture, &ignore).expect("a listed directory is an input");
    let inputs = [crate::input::Input {
        path: "d".to_owned(),
        id,
        oid: None,
        oid_basis: None,
    }];
    std::fs::write(fixture.0.join("d/b"), b"ignored").unwrap();
    let after_ignored: Vec<_> = crate::input::verify(&fixture.0, &inputs, true)
        .iter()
        .map(|m| (m.path.clone(), m.why))
        .collect();
    assert!(
        after_ignored.is_empty(),
        "an ignored name changed the listing: {after_ignored:?}"
    );
    std::fs::write(fixture.0.join("d/c"), b"untracked").unwrap();
    assert!(
        !crate::input::verify(&fixture.0, &inputs, true).is_empty(),
        "an untracked name that is not ignored must change the listing"
    );
    std::fs::remove_file(fixture.0.join("d/c")).unwrap();
    git_ok(&fixture.0, &["add", "-f", "--", "d/b"]);
    let after_tracked: Vec<_> = crate::input::verify(&fixture.0, &inputs, true)
        .iter()
        .map(|m| (m.path.clone(), m.why))
        .collect();
    assert_eq!(
        after_tracked,
        [("d".to_owned(), "changed")],
        "a tracked name must change the listing"
    );
}

// Overlay decision Q7 and Q8: where the checkout is a git repository, only tracked files count, and
// `.git` never does. Rules T1 to T6 and G1 to G2 are in the S3 design, section 6. Each defect test
// fails on the tree before its fix. A control passes before and after it, except
// `control_e1_4_git_metadata_read_with_a_tracked_change_runs`, which also reads `.git` and so fails
// before the fix at the same refusal.

#[cfg(unix)]
fn git_checkout(files: &[(&str, &[u8])], tracked: &[&str]) -> Fixture {
    let fixture = Fixture::new();
    git_ok(&fixture.0, &["init", "-q"]);
    for (path, bytes) in files {
        let path = fixture.0.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }
    if !tracked.is_empty() {
        let mut args = vec!["add", "--"];
        args.extend_from_slice(tracked);
        git_ok(&fixture.0, &args);
    }
    fixture
}

#[cfg(unix)]
#[test]
fn metadata_only_tracked_file_compares_current_index_not_old_bytes() {
    let fixture = git_checkout(&[("d/a", b"first")], &["d/a"]);
    let recorded = record_with(&fixture, |host| {
        let node = walk(host, "d/a");
        host.getattr(node).unwrap();
    })
    .unwrap();
    let input = recorded
        .inputs
        .iter()
        .find(|input| input.path == "d/a")
        .unwrap();
    assert_eq!(input.id, "fp");
    assert!(input.oid.is_none() && input.oid_basis.is_none());
    std::fs::write(fixture.0.join("d/a"), b"second").unwrap();
    assert!(
        !crate::input::verify(&fixture.0, &recorded.inputs, true).is_empty(),
        "dirty must miss"
    );
    git_ok(&fixture.0, &["add", "--", "d/a"]);
    assert!(
        crate::input::verify(&fixture.0, &recorded.inputs, true).is_empty(),
        "staged bytes must hit"
    );
    std::fs::write(fixture.0.join("d/a"), b"").unwrap();
    git_ok(&fixture.0, &["add", "--", "d/a"]);
    assert!(
        !crate::input::verify(&fixture.0, &recorded.inputs, true).is_empty(),
        "empty must miss"
    );
    std::fs::remove_file(fixture.0.join("d/a")).unwrap();
    assert!(
        !crate::input::verify(&fixture.0, &recorded.inputs, true).is_empty(),
        "removed must miss"
    );
}

#[cfg(unix)]
#[test]
fn data_access_without_a_read_keeps_the_file_but_not_its_environment_mentions() {
    let fixture = git_checkout(&[("d/a", b"BUILD_OPTIONS")], &["d/a"]);
    let host = fixture.host();
    let node = walk(&host, "d/a");
    host.open(node, libc::O_RDONLY as u32).unwrap();
    host.release(node);
    let trace = host.finish();
    let touch = trace.touched[&fixture.0.join("d/a")];
    assert!(touch.read_access);
    assert!(!touch.content);
    let recorded =
        crate::run::assemble(&fixture.0, &fixture.0, &trace, &Ignore::new(&[], None, &[])).unwrap();
    assert!(recorded
        .inputs
        .iter()
        .any(|i| i.path == "d/a" && i.id.starts_with("f:")));
}

#[cfg(unix)]
#[test]
fn metadata_presence_rejects_mode_changes_and_lost_index_entry() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = git_checkout(&[("d/a", b"content")], &["d/a"]);
    let path = fixture.0.join("d/a");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    git_ok(&fixture.0, &["add", "--", "d/a"]);
    let recorded = record_with(&fixture, |host| {
        host.getattr(walk(host, "d/a")).unwrap();
    })
    .unwrap();
    assert_eq!(
        recorded
            .inputs
            .iter()
            .find(|input| input.path == "d/a")
            .unwrap()
            .id,
        "xp"
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!crate::input::verify(&fixture.0, &recorded.inputs, true).is_empty());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    git_ok(&fixture.0, &["rm", "--cached", "--", "d/a"]);
    assert!(!crate::input::verify(&fixture.0, &recorded.inputs, true).is_empty());
}

#[cfg(unix)]
#[test]
fn metadata_candidates_preserve_dirty_empty_untracked_and_protected_guards() {
    let fixture = git_checkout(
        &[
            ("d/clean", b"clean"),
            ("d/dirty", b"original"),
            ("d/empty", b""),
            ("d/.env", b"secret"),
            ("d/untracked", b"local"),
            ("d/ignored", b"local"),
        ],
        &["d/clean", "d/dirty", "d/empty"],
    );
    git_ignore(&fixture.0, "d/ignored");
    git_ok(&fixture.0, &["add", "-f", "--", "d/.env"]);
    std::fs::write(fixture.0.join("d/dirty"), b"modified").unwrap();
    let recorded = record_with(&fixture, |host| {
        for path in [
            "d/clean",
            "d/dirty",
            "d/empty",
            "d/.env",
            "d/untracked",
            "d/ignored",
        ] {
            host.getattr(walk(host, path)).unwrap();
        }
    })
    .unwrap();
    let id = |path: &str| {
        recorded
            .inputs
            .iter()
            .find(|input| input.path == path)
            .unwrap()
            .id
            .as_str()
    };
    assert_eq!(id("d/clean"), "fp");
    assert!(id("d/dirty").starts_with("f:"));
    assert!(id("d/empty").starts_with("f:"));
    assert!(id("d/.env").starts_with("pf:"));
    assert!(id("d/untracked").starts_with("f:"));
    assert_eq!(id("d/ignored"), "a");
}

#[cfg(unix)]
#[test]
fn content_read_through_link_overrides_metadata_in_either_key_order() {
    for alias in ["a", "z"] {
        let fixture = git_checkout(&[("m/file", b"content")], &["m/file"]);
        std::os::unix::fs::symlink("m", fixture.0.join(alias)).unwrap();
        git_ok(&fixture.0, &["add", "--", alias]);
        let recorder = Recorder::new(fixture.0.clone());
        let direct = fixture.0.join("m/file");
        let linked = fixture.0.join(alias).join("file");
        let stat = identity::file_stat(&std::fs::metadata(&direct).unwrap());
        recorder.touch(&direct, Seen::File(stat, ReadHash::NotNeeded), false);
        recorder.touch(&linked, Seen::File(stat, ReadHash::NotNeeded), true);
        let trace = recorder.finish();
        let recorded =
            crate::run::assemble(&fixture.0, &fixture.0, &trace, &Ignore::new(&[], None, &[]))
                .unwrap();
        let input = recorded
            .inputs
            .iter()
            .find(|input| input.path == "m/file")
            .unwrap();
        assert!(input.id.starts_with("f:"), "alias {alias}: {}", input.id);
        std::fs::write(&direct, b"changed").unwrap();
        git_ok(&fixture.0, &["add", "--", "m/file"]);
        assert!(!crate::input::verify(&fixture.0, &recorded.inputs, true).is_empty());
    }
}

/// Records what `act` does, through the host and the assembly a real run uses.
#[cfg(unix)]
fn record_with(
    fixture: &Fixture,
    act: impl FnOnce(&TestHost),
) -> Result<crate::run::Assembled, crate::run::NotRecorded> {
    let host = fixture.host();
    act(&host);
    let trace = host.finish();
    assert!(trace.unsound.is_empty(), "{:?}", trace.unsound);
    crate::run::assemble(&fixture.0, &fixture.0, &trace, &Ignore::new(&[], None, &[]))
}

#[cfg(unix)]
fn walk(host: &TestHost, path: &str) -> Node {
    path.split('/')
        .filter(|part| !part.is_empty())
        .fold(host.root(0), |node, part| {
            host.lookup(node, OsStr::new(part)).unwrap().0
        })
}

/// Opens the file at `path` and reads it.
#[cfg(unix)]
fn read_path(host: &TestHost, path: &str) {
    let node = walk(host, path);
    let mut buffer = [0u8; 4096];
    host.read(node, 0, &mut buffer).unwrap();
}

/// Lists the directory at `path`, names only.
#[cfg(unix)]
fn list_path(host: &TestHost, path: &str) {
    host.list(walk(host, path), false).unwrap();
}

/// Looks up a name that does not exist, as a command that probes for a file does.
#[cfg(unix)]
fn lookup_absent(host: &TestHost, path: &str) {
    let (dir, name) = path.rsplit_once('/').unwrap();
    assert!(host.lookup(walk(host, dir), OsStr::new(name)).is_err());
}

#[cfg(unix)]
fn input_has(inputs: &[crate::input::Input], path: &str) -> bool {
    inputs.iter().any(|input| input.path == path)
}

#[cfg(unix)]
fn under(path: &str, dir: &str) -> bool {
    path == dir || path.starts_with(&format!("{dir}/"))
}

#[cfg(unix)]
#[test]
fn review_e1_1_git_ignored_file_read_is_held_as_absent_from_git() {
    let fixture = git_checkout(&[("d/a", b"tracked"), ("d/b", b"untracked")], &["d/a"]);
    git_ignore(&fixture.0, "d/b");
    let recorded = record_with(&fixture, |host| read_path(host, "d/b")).unwrap();
    let held = recorded.inputs.iter().find(|input| input.path == "d/b");
    assert_eq!(
        held.map(|input| input.id.as_str()),
        Some("a"),
        "{:?}",
        input_paths(&recorded.inputs)
    );
    std::fs::write(fixture.0.join("d/b"), b"changed").unwrap();
    assert!(crate::input::verify(&fixture.0, &recorded.inputs, true).is_empty());
}

#[cfg(unix)]
#[test]
fn control_e1_1_tracked_file_read_is_an_input_and_its_change_runs() {
    let fixture = git_checkout(&[("d/a", b"tracked"), ("d/b", b"tracked")], &["d/a", "d/b"]);
    let recorded = record_with(&fixture, |host| read_path(host, "d/b")).unwrap();
    assert!(
        input_has(&recorded.inputs, "d/b"),
        "{:?}",
        input_paths(&recorded.inputs)
    );
    std::fs::write(fixture.0.join("d/b"), b"changed").unwrap();
    assert!(!crate::input::verify(&fixture.0, &recorded.inputs, true).is_empty());
}

#[cfg(unix)]
#[test]
fn review_e1_2_git_ignored_directory_is_held_as_absent_from_git() {
    let fixture = git_checkout(
        &[
            ("d/a", b"tracked"),
            ("gen/x", b"generated"),
            ("gen/y", b"generated"),
        ],
        &["d/a"],
    );
    git_ignore(&fixture.0, "gen/");
    let recorded = record_with(&fixture, |host| {
        list_path(host, "gen");
        read_path(host, "gen/x");
    })
    .unwrap();
    let held: Vec<(&str, &str)> = recorded
        .inputs
        .iter()
        .filter(|input| under(&input.path, "gen"))
        .map(|input| (input.path.as_str(), input.id.as_str()))
        .collect();
    assert_eq!(held, [("gen", "a")], "{:?}", input_paths(&recorded.inputs));
    std::fs::write(fixture.0.join("gen/x"), b"regenerated").unwrap();
    assert!(crate::input::verify(&fixture.0, &recorded.inputs, true).is_empty());
}

#[cfg(unix)]
#[test]
fn control_e1_2_tracked_directory_listing_and_read_run_on_change() {
    let fixture = git_checkout(&[("d/a", b"tracked"), ("d/x", b"tracked")], &["d/a", "d/x"]);
    let recorded = record_with(&fixture, |host| {
        list_path(host, "d");
        read_path(host, "d/x");
    })
    .unwrap();
    assert!(
        input_has(&recorded.inputs, "d/x"),
        "{:?}",
        input_paths(&recorded.inputs)
    );
    std::fs::write(fixture.0.join("d/x"), b"changed").unwrap();
    assert!(!crate::input::verify(&fixture.0, &recorded.inputs, true).is_empty());
}

#[cfg(unix)]
#[test]
fn config_that_appeared_during_the_run_cannot_be_a_witnessed_miss() {
    let fixture = git_checkout(&[("d/a", b"tracked")], &["d/a"]);
    let path = fixture.0.join("d/.npmrc");
    let result = record_with(&fixture, |host| {
        lookup_absent(host, "d/.npmrc");
        std::fs::write(&path, b"transient").unwrap();
        read_path(host, "d/.npmrc");
        std::fs::remove_file(&path).unwrap();
    });
    assert!(matches!(result, Err(crate::run::NotRecorded::Changed { key }) if key == "d/.npmrc"));
}

#[cfg(unix)]
#[test]
fn a_protected_read_under_an_untracked_parent_binds_the_file_itself() {
    let fixture = git_checkout(
        &[("d/a", b"tracked"), ("scratch/.env", b"untracked")],
        &["d/a"],
    );
    let recorded = record_with(&fixture, |host| read_path(host, "scratch/.env")).unwrap();
    let input = recorded
        .inputs
        .iter()
        .find(|i| i.path == "scratch/.env")
        .unwrap();
    assert!(input.id.starts_with("pf:"));
    assert!(input.oid.is_none() && input.oid_basis.is_none());
    assert!(!recorded.collapsed_protected_read);
    assert!(crate::input::verify(&fixture.0, &recorded.inputs, true).is_empty());
    std::fs::write(fixture.0.join("scratch/.env"), b"changed").unwrap();
    let changed = crate::input::verify(&fixture.0, &recorded.inputs, true);
    assert!(changed
        .iter()
        .any(|i| i.path == "scratch/.env" && i.why == "changed"));
}

#[cfg(unix)]
#[test]
fn an_empty_index_preserves_a_root_config_lookup() {
    let fixture = git_checkout(&[], &[]);
    let recorded = record_with(&fixture, |host| lookup_absent(host, "/.npmrc")).unwrap();
    assert!(recorded
        .inputs
        .iter()
        .any(|i| i.path == ".npmrc" && i.id == "n"));
    assert!(!recorded.collapsed_protected_read);
}

#[cfg(unix)]
#[test]
fn protected_lookups_distinguish_real_reads_from_missing_files() {
    let fixture = git_checkout(&[("d/a", b"tracked"), ("d/.env", b"untracked")], &["d/a"]);
    let recorded = record_with(&fixture, |host| {
        lookup_absent(host, "d/.npmrc");
        lookup_absent(host, "d/.env.private");
        read_path(host, "d/.env");
    })
    .unwrap();
    let verify = || crate::input::verify(&fixture.0, &recorded.inputs, true);
    assert!(verify().is_empty());
    for name in ["d/.npmrc", "d/.env.private"] {
        assert!(recorded
            .inputs
            .iter()
            .any(|i| i.path == name && i.id == "n"));
        std::fs::write(fixture.0.join(name), b"appeared").unwrap();
        assert!(verify()
            .iter()
            .any(|i| i.path == name && i.why == "appeared"));
        std::fs::remove_file(fixture.0.join(name)).unwrap();
        assert!(verify().is_empty());
    }
    std::fs::remove_file(fixture.0.join("d/.env")).unwrap();
    assert!(verify()
        .iter()
        .any(|i| i.path == "d/.env" && i.why == "removed"));
}

#[cfg(unix)]
#[test]
fn review_e1_3_absent_name_created_git_ignored_still_skips() {
    let fixture = git_checkout(&[("d/a", b"tracked")], &["d/a"]);
    git_ignore(&fixture.0, "d/missing");
    let recorded = record_with(&fixture, |host| lookup_absent(host, "d/missing")).unwrap();
    assert!(
        input_has(&recorded.inputs, "d/missing"),
        "{:?}",
        input_paths(&recorded.inputs)
    );
    std::fs::write(fixture.0.join("d/missing"), b"untracked").unwrap();
    assert!(crate::input::verify(&fixture.0, &recorded.inputs, true).is_empty());
}

#[cfg(unix)]
#[test]
fn review_e1_3_absent_name_added_to_git_runs_again() {
    let fixture = git_checkout(&[("d/a", b"tracked")], &["d/a"]);
    let recorded = record_with(&fixture, |host| lookup_absent(host, "d/missing")).unwrap();
    std::fs::write(fixture.0.join("d/missing"), b"tracked").unwrap();
    git_ok(&fixture.0, &["add", "--", "d/missing"]);
    assert!(!crate::input::verify(&fixture.0, &recorded.inputs, true).is_empty());
}

#[cfg(unix)]
#[test]
fn control_e1_3_absent_name_that_stays_absent_skips() {
    let fixture = git_checkout(&[("d/a", b"tracked")], &["d/a"]);
    let recorded = record_with(&fixture, |host| lookup_absent(host, "d/missing")).unwrap();
    assert!(crate::input::verify(&fixture.0, &recorded.inputs, true).is_empty());
}

#[cfg(unix)]
#[test]
fn review_e1_4_git_metadata_read_is_recorded_without_an_input() {
    let fixture = git_checkout(&[("d/a", b"tracked")], &["d/a"]);
    let recorded = record_with(&fixture, |host| {
        read_path(host, ".git/HEAD");
        read_path(host, "d/a");
    })
    .unwrap();
    assert!(!recorded
        .inputs
        .iter()
        .any(|input| under(&input.path, ".git")));
    assert!(input_has(&recorded.inputs, "d/a"));
    std::fs::write(fixture.0.join(".git/HEAD"), b"ref: refs/heads/other\n").unwrap();
    assert!(crate::input::verify(&fixture.0, &recorded.inputs, true).is_empty());
}

#[cfg(unix)]
#[test]
fn control_e1_4_git_metadata_read_with_a_tracked_change_runs() {
    let fixture = git_checkout(&[("d/a", b"tracked")], &["d/a"]);
    let recorded = record_with(&fixture, |host| {
        read_path(host, ".git/HEAD");
        read_path(host, "d/a");
    })
    .unwrap();
    std::fs::write(fixture.0.join("d/a"), b"changed").unwrap();
    assert!(!crate::input::verify(&fixture.0, &recorded.inputs, true).is_empty());
}

#[cfg(unix)]
#[test]
fn review_e1_4_writing_under_git_is_recorded_without_an_output() {
    let fixture = git_checkout(&[("d/a", b"tracked")], &["d/a"]);
    let recorded = record_with(&fixture, |host| {
        let git = walk(host, ".git");
        host.create(
            git,
            OsStr::new("config.worktree"),
            crate::overlay::NewKind::File { mode: 0o644 },
            true,
        )
        .unwrap();
    })
    .unwrap();
    assert!(!recorded
        .outputs
        .iter()
        .any(|output| under(&output.path, ".git")));
}

#[cfg(unix)]
#[test]
fn control_e1_4_writing_outside_git_is_an_output() {
    let fixture = git_checkout(&[("d/a", b"tracked")], &["d/a"]);
    let recorded = record_with(&fixture, |host| {
        let dir = walk(host, "d");
        host.create(
            dir,
            OsStr::new("out.txt"),
            crate::overlay::NewKind::File { mode: 0o644 },
            true,
        )
        .unwrap();
    })
    .unwrap();
    assert!(recorded
        .outputs
        .iter()
        .any(|output| output.path == "d/out.txt"));
}

#[cfg(unix)]
#[test]
fn review_e1_6_attribute_listing_holds_git_ignored_entries_as_absent_from_git() {
    let fixture = git_checkout(&[("d/a", b"tracked"), ("d/b", b"untracked")], &["d/a"]);
    git_ignore(&fixture.0, "d/b");
    let recorded = record_with(&fixture, |host| {
        host.list(walk(host, "d"), true).unwrap();
    })
    .unwrap();
    let held = recorded.inputs.iter().find(|input| input.path == "d/b");
    assert_eq!(
        held.map(|input| input.id.as_str()),
        Some("a"),
        "{:?}",
        input_paths(&recorded.inputs)
    );
    let expected = listing_id(tracked_names(&fixture.0, "d"));
    let listed = recorded.inputs.iter().find(|input| input.path == "d");
    assert_eq!(
        listed.map(|input| input.id.as_str()),
        Some(expected.as_str())
    );
}

#[cfg(unix)]
#[test]
fn control_e1_6_attribute_listing_of_tracked_entries_is_the_listing() {
    let fixture = git_checkout(&[("d/a", b"tracked"), ("d/b", b"tracked")], &["d/a", "d/b"]);
    let recorded = record_with(&fixture, |host| {
        host.list(walk(host, "d"), true).unwrap();
    })
    .unwrap();
    let expected = listing_id(tracked_names(&fixture.0, "d"));
    let listed = recorded.inputs.iter().find(|input| input.path == "d");
    assert_eq!(
        listed.map(|input| input.id.as_str()),
        Some(expected.as_str())
    );
}

#[cfg(unix)]
#[test]
fn control_e1_7_a_workspace_without_git_counts_an_untracked_read() {
    let fixture = Fixture::new();
    std::fs::create_dir(fixture.0.join("d")).unwrap();
    std::fs::write(fixture.0.join("d/b"), b"plain").unwrap();
    let recorded = record_with(&fixture, |host| read_path(host, "d/b")).unwrap();
    assert!(
        input_has(&recorded.inputs, "d/b"),
        "{:?}",
        input_paths(&recorded.inputs)
    );
}

#[cfg(unix)]
#[test]
fn control_e1_7_a_nested_repository_untracked_read_counts() {
    let fixture = git_checkout(&[("d/a", b"tracked")], &["d/a"]);
    let nested = fixture.0.join("sub");
    std::fs::create_dir(&nested).unwrap();
    git_ok(&nested, &["init", "-q"]);
    std::fs::write(nested.join("x"), b"untracked in a nested repository").unwrap();
    let recorded = record_with(&fixture, |host| read_path(host, "sub/x")).unwrap();
    assert!(
        input_has(&recorded.inputs, "sub/x"),
        "{:?}",
        input_paths(&recorded.inputs)
    );
}

#[cfg(unix)]
#[test]
fn review_e1_8_unreadable_index_is_not_recorded_and_the_reason_names_it() {
    let fixture = Fixture::new();
    std::fs::create_dir(fixture.0.join(".git")).unwrap();
    std::fs::create_dir(fixture.0.join("d")).unwrap();
    std::fs::write(fixture.0.join("d/a"), b"tracked").unwrap();
    let Err(error) = record_with(&fixture, |host| read_path(host, "d/a")) else {
        panic!("a run with an unreadable index must not be recorded");
    };
    assert!(error.to_string().contains("index"), "{error}");
}

#[cfg(unix)]
#[test]
fn control_e1_8_a_readable_index_records_the_read() {
    let fixture = git_checkout(&[("d/a", b"tracked")], &["d/a"]);
    let recorded = record_with(&fixture, |host| read_path(host, "d/a")).unwrap();
    assert!(input_has(&recorded.inputs, "d/a"));
}

#[cfg(target_os = "macos")]
#[test]
fn control_e1_8_a_tracked_file_opened_under_another_case_stays_an_input() {
    let fixture = git_checkout(&[("d/File.txt", b"tracked")], &["d/File.txt"]);
    if !fixture.0.join(".GIT").exists() {
        // A case-sensitive volume does not fold names, so there is nothing to keep.
        return;
    }
    let recorded = record_with(&fixture, |host| read_path(host, "d/file.txt")).unwrap();
    assert!(
        recorded
            .inputs
            .iter()
            .any(|input| input.path.eq_ignore_ascii_case("d/file.txt")),
        "{:?}",
        input_paths(&recorded.inputs)
    );
}

#[cfg(unix)]
#[test]
fn review_e1_9_absent_input_still_matches_when_the_name_exists_git_ignored() {
    let fixture = git_checkout(&[("d/a", b"tracked")], &["d/a"]);
    git_ignore(&fixture.0, "d/missing");
    let absent = crate::input::Input {
        path: "d/missing".to_owned(),
        id: "a".to_owned(),
        oid: None,
        oid_basis: None,
    };
    std::fs::write(fixture.0.join("d/missing"), b"untracked").unwrap();
    assert!(crate::input::verify(&fixture.0, std::slice::from_ref(&absent), true).is_empty());
}

#[cfg(unix)]
#[test]
fn control_e1_9_absent_input_mismatches_when_the_name_exists_and_is_tracked() {
    let fixture = git_checkout(&[("d/a", b"tracked")], &["d/a"]);
    let absent = crate::input::Input {
        path: "d/missing".to_owned(),
        id: "a".to_owned(),
        oid: None,
        oid_basis: None,
    };
    std::fs::write(fixture.0.join("d/missing"), b"tracked").unwrap();
    git_ok(&fixture.0, &["add", "--", "d/missing"]);
    assert!(!crate::input::verify(&fixture.0, std::slice::from_ref(&absent), true).is_empty());
}

// Overlay decision T7: a candidate the tracked rule drops is held through its top-most untracked
// prefix, so a later `git add` of the candidate changes the proof.

#[cfg(unix)]
fn held_as_absent(inputs: &[crate::input::Input], path: &str) -> bool {
    inputs
        .iter()
        .any(|input| input.path == path && input.id == "a")
}

#[cfg(unix)]
#[test]
fn review_t7_git_ignored_directory_is_one_input_for_all_its_touches() {
    let fixture = git_checkout(
        &[
            ("src/a.rs", b"tracked"),
            ("node_modules/x/index.js", b"dependency"),
            ("node_modules/y/readme", b"dependency"),
        ],
        &["src/a.rs"],
    );
    git_ignore(&fixture.0, "node_modules/");
    let recorded = record_with(&fixture, |host| {
        list_path(host, "node_modules/x");
        read_path(host, "node_modules/x/index.js");
        lookup_absent(host, "node_modules/y/package.json");
    })
    .unwrap();
    let held: Vec<&str> = recorded
        .inputs
        .iter()
        .filter(|input| under(&input.path, "node_modules"))
        .map(|input| input.path.as_str())
        .collect();
    assert_eq!(
        held,
        ["node_modules"],
        "{:?}",
        input_paths(&recorded.inputs)
    );
    assert!(held_as_absent(&recorded.inputs, "node_modules"));
    assert!(crate::input::verify(&fixture.0, &recorded.inputs, true).is_empty());
    git_ok(&fixture.0, &["add", "-f", "--", "node_modules/x/index.js"]);
    assert!(!crate::input::verify(&fixture.0, &recorded.inputs, true).is_empty());
}

#[cfg(unix)]
#[test]
fn review_t7_absent_name_under_a_git_ignored_directory_is_held_by_that_directory() {
    let fixture = git_checkout(
        &[("src/a.rs", b"tracked"), (".cargo/notes", b"untracked")],
        &["src/a.rs"],
    );
    git_ignore(&fixture.0, ".cargo/");
    let recorded = record_with(&fixture, |host| {
        lookup_absent(host, ".cargo/config.toml");
    })
    .unwrap();
    assert!(
        held_as_absent(&recorded.inputs, ".cargo"),
        "{:?}",
        input_paths(&recorded.inputs)
    );
    assert!(crate::input::verify(&fixture.0, &recorded.inputs, true).is_empty());
    std::fs::write(fixture.0.join(".cargo/config.toml"), b"[build]\n").unwrap();
    git_ok(&fixture.0, &["add", "-f", "--", ".cargo/config.toml"]);
    assert!(!crate::input::verify(&fixture.0, &recorded.inputs, true).is_empty());
}

#[cfg(unix)]
#[test]
fn control_t7_a_nested_repository_is_counted_and_holds_no_marker() {
    let fixture = git_checkout(&[("src/a.rs", b"tracked")], &["src/a.rs"]);
    let nested = fixture.0.join("sub");
    std::fs::create_dir(&nested).unwrap();
    git_ok(&nested, &["init", "-q"]);
    std::fs::write(nested.join("x"), b"nested").unwrap();
    let recorded = record_with(&fixture, |host| read_path(host, "sub/x")).unwrap();
    assert!(
        input_has(&recorded.inputs, "sub/x") && !held_as_absent(&recorded.inputs, "sub"),
        "{:?}",
        input_paths(&recorded.inputs)
    );
    std::fs::write(nested.join("x"), b"changed").unwrap();
    assert!(!crate::input::verify(&fixture.0, &recorded.inputs, true).is_empty());
}

#[cfg(unix)]
#[test]
fn review_t7_a_held_path_that_disappears_from_disk_still_proves() {
    let fixture = git_checkout(
        &[("src/a.rs", b"tracked"), (".cargo/notes", b"untracked")],
        &["src/a.rs"],
    );
    git_ignore(&fixture.0, ".cargo/");
    let recorded = record_with(&fixture, |host| read_path(host, ".cargo/notes")).unwrap();
    assert!(
        held_as_absent(&recorded.inputs, ".cargo"),
        "{:?}",
        input_paths(&recorded.inputs)
    );
    std::fs::remove_dir_all(fixture.0.join(".cargo")).unwrap();
    assert!(crate::input::verify(&fixture.0, &recorded.inputs, true).is_empty());
}

#[cfg(unix)]
#[test]
fn protected_transient_write_binds_real_absence_in_and_out_of_git() {
    for fixture in [
        Fixture::new(),
        git_checkout(&[("source", b"tracked")], &["source"]),
    ] {
        let recorded = record_with(&fixture, |host| {
            let name = OsStr::new("fixture.key");
            host.create(
                host.root(0),
                name,
                crate::overlay::NewKind::File { mode: 0o600 },
                true,
            )
            .unwrap();
            host.write(walk(host, "fixture.key"), 0, b"temporary")
                .unwrap();
            host.remove(host.root(0), name, false).unwrap();
        })
        .unwrap();
        let prior = recorded
            .priors
            .iter()
            .find(|v| v.path == "fixture.key")
            .unwrap();
        assert_eq!(prior.id, "n");
        assert!(prior.oid.is_none() && prior.oid_basis.is_none());
        assert!(crate::input::verify(&fixture.0, &recorded.priors, false).is_empty());
        std::fs::write(fixture.0.join("fixture.key"), b"appeared").unwrap();
        assert!(!crate::input::verify(&fixture.0, &recorded.priors, false).is_empty());
    }
}

#[cfg(unix)]
#[test]
fn protected_rewrite_keeps_the_original_fingerprint_even_when_untracked() {
    for tracked in [true, false] {
        let fixture = git_checkout(
            &[("fixture.key", b"first"), ("source", b"tracked")],
            if tracked {
                &["source", "fixture.key"]
            } else {
                &["source"]
            },
        );
        let recorded = record_with(&fixture, |host| {
            read_path(host, "fixture.key");
            host.write(walk(host, "fixture.key"), 0, b"other").unwrap();
        })
        .unwrap();
        let prior = recorded
            .priors
            .iter()
            .find(|v| v.path == "fixture.key")
            .unwrap();
        assert!(prior.id.starts_with("pf:"));
        assert!(prior.oid.is_none() && prior.oid_basis.is_none());
        if tracked {
            assert!(recorded
                .inputs
                .iter()
                .any(|v| v.path == prior.path && v.id == prior.id));
        }
        let path = fixture.0.join("fixture.key");
        assert!(!crate::input::verify(&fixture.0, &recorded.priors, false).is_empty());
        std::fs::write(&path, b"first").unwrap();
        assert!(crate::input::verify(&fixture.0, &recorded.priors, false).is_empty());
        std::fs::remove_file(&path).unwrap();
        assert!(!crate::input::verify(&fixture.0, &recorded.priors, false).is_empty());
    }
}

// Overlay decision T8: an ordinary git-ignored output binds no prior.

#[cfg(unix)]
#[test]
fn review_t8_git_ignored_output_records_its_prior_as_absent_and_binds_nothing() {
    let fixture = git_checkout(
        &[("src/a.rs", b"tracked"), ("cache/out", b"stale")],
        &["src/a.rs"],
    );
    git_ignore(&fixture.0, "cache/");
    let recorded = record_with(&fixture, |host| {
        read_path(host, "cache/out");
        host.write(walk(host, "cache/out"), 0, b"fresh").unwrap();
    })
    .unwrap();
    let prior = recorded
        .priors
        .iter()
        .find(|input| input.path == "cache/out");
    assert_eq!(
        prior.map(|input| input.id.as_str()),
        Some("a"),
        "{:?}",
        input_paths(&recorded.priors)
    );
    assert!(
        !input_has(&recorded.inputs, "cache/out"),
        "{:?}",
        input_paths(&recorded.inputs)
    );
    assert!(recorded
        .outputs
        .iter()
        .any(|output| output.path == "cache/out" && output.id.starts_with("f:")));
}

#[cfg(unix)]
#[test]
fn control_t8_tracked_output_keeps_its_prior_and_binds_it() {
    let fixture = git_checkout(&[("src/a.rs", b"tracked")], &["src/a.rs"]);
    let prior = crate::input::identify(&fixture.0.join("src/a.rs"), true, false).unwrap();
    let recorded = record_with(&fixture, |host| {
        read_path(host, "src/a.rs");
        host.write(walk(host, "src/a.rs"), 0, b"fresh").unwrap();
    })
    .unwrap();
    let bound = recorded
        .priors
        .iter()
        .find(|input| input.path == "src/a.rs");
    assert_eq!(
        bound.map(|input| input.id.as_str()),
        Some(prior.as_str()),
        "{:?}",
        input_paths(&recorded.priors)
    );
    assert!(
        recorded
            .inputs
            .iter()
            .any(|input| input.path == "src/a.rs" && input.id == prior),
        "{:?}",
        input_paths(&recorded.inputs)
    );
}

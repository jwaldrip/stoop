use super::*;
use crate::shim::events::FileEvent;
use crate::shim::Evidence;
use crate::trace::Touch;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

static SERIAL: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "stoop-shim-compose-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(fs::canonicalize(path).unwrap())
    }

    fn file(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"input").unwrap();
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn event(path: PathBuf, ok: bool) -> FileEvent {
    FileEvent {
        runtime: "fake",
        op: "open".into(),
        path: FilePath::Utf8(path),
        ok,
    }
}

fn ignore() -> Ignore {
    Ignore::new(&["ignored".into()], None, &[])
}

#[test]
fn overlay_drops_outside_hook_reads_but_refuses_unobserved_inside_reads() {
    let fixture = Fixture::new();
    let outside = Fixture::new();
    let outside_file = outside.file("outside");
    let inside_file = fixture.file("inside");
    let mut trace = Trace {
        overlay_view: Some("view".into()),
        overlay_roots: vec![fixture.0.clone()],
        ..Trace::default()
    };
    let collection = Collected {
        evidence: Evidence::default(),
        files: vec![
            event(outside_file.clone(), true),
            event(inside_file.clone(), true),
        ],
        problems: vec![],
    };
    apply(
        &mut trace,
        collection,
        &ignore(),
        &fixture.0,
        &fixture.0,
        None,
        true,
    );
    assert_eq!(trace.unsound.len(), 1);
    assert!(trace.unsound[0].contains(inside_file.to_str().unwrap()));
    assert!(!trace.unsound[0].contains(outside_file.to_str().unwrap()));
}

#[test]
fn additions_preserve_existing_trace_state_and_refuse_uncovered_files() {
    let fixture = Fixture::new();
    let covered = fixture.file("input");
    let missed = fixture.file("missed");
    let ignored = fixture.file("ignored/input");
    let mut trace = Trace::default();
    trace.unsound.push("prior refusal".into());
    trace.touched.insert(covered.clone(), Touch::default());
    trace.shim = Some(Evidence {
        env: [("EXISTING".into(), "existing reason")].into(),
        ..Evidence::default()
    });
    let collection = Collected {
        evidence: Evidence {
            env: [("GITHUB_DYNAMIC".into(), "read through the fake hook")].into(),
            enumerated: Some("read through the fake hook"),
            hellos: [("fake", 1)].into(),
            file_events: 3,
            capped: true,
        },
        files: vec![
            event(covered.clone(), true),
            event(missed.clone(), true),
            event(ignored, true),
        ],
        problems: vec!["a damaged event".into()],
    };
    apply(
        &mut trace,
        collection,
        &ignore(),
        &fixture.0,
        &fixture.0,
        None,
        true,
    );
    assert!(trace.reads_full_environment);
    assert_eq!(trace.unsound.len(), 3);
    assert_eq!(trace.unsound[0], "prior refusal");
    assert!(trace.unsound[1].contains("runtime hook evidence: a damaged event"));
    assert!(trace.unsound[2].contains(&format!("the fake hook saw open {}", missed.display())));
    assert!(trace.touched.contains_key(&covered));
    let evidence = trace.shim.as_ref().unwrap();
    assert_eq!(evidence.env["EXISTING"], "existing reason");
    assert_eq!(evidence.env["GITHUB_DYNAMIC"], "read through the fake hook");
    assert_eq!(evidence.hellos["fake"], 1);
    assert_eq!(evidence.file_events, 3);
    assert!(evidence.capped);
}

#[test]
fn tracer_writes_listings_created_directories_and_outside_misses_are_covered() {
    let fixture = Fixture::new();
    let written = fixture.0.join("write");
    let listing = fixture.0.join("listing");
    let generated = fixture.0.join("generated");
    let outside = fixture
        .0
        .parent()
        .unwrap()
        .join("stoop-shim-missing-outside");
    let mut trace = Trace::default();
    trace.written.insert(written.clone());
    trace.created_dirs.push(generated.clone());
    trace.listings.insert(
        listing.clone(),
        crate::trace::identity::ListSeen {
            stat: crate::trace::identity::DirSeen {
                dev: 0,
                ino: 0,
                mtime_ns: 0,
                ctime_ns: 0,
            },
            names: None,
        },
    );
    let files = vec![
        event(written, true),
        event(listing, true),
        event(generated.join("new/input"), true),
        event(outside, false),
    ];
    apply(
        &mut trace,
        Collected {
            files,
            ..Collected::default()
        },
        &ignore(),
        &fixture.0,
        &fixture.0,
        None,
        true,
    );
    assert!(trace.unsound.is_empty(), "{:?}", trace.unsound);
}

#[test]
fn missing_inside_and_raw_paths_refuse_the_recording() {
    let fixture = Fixture::new();
    let mut trace = Trace::default();
    let files = vec![
        event(fixture.0.join("missing"), false),
        FileEvent {
            runtime: "fake",
            op: "stat".into(),
            path: FilePath::Raw("ff".into()),
            ok: false,
        },
    ];
    apply(
        &mut trace,
        Collected {
            files,
            ..Collected::default()
        },
        &ignore(),
        &fixture.0,
        &fixture.0,
        None,
        true,
    );
    assert_eq!(trace.unsound.len(), 2);
    assert!(trace.unsound[0].contains("tracer did not see"));
    assert!(trace.unsound[1].contains("non-UTF-8 path"));
}

#[test]
fn writes_into_install_or_failed_verification_refuse_even_when_ignored() {
    let fixture = Fixture::new();
    let install = fixture.0.join("ignored/install");
    let mut trace = Trace::default();
    trace.written.insert(install.join("hook"));
    apply(
        &mut trace,
        Collected::default(),
        &ignore(),
        &fixture.0,
        &fixture.0,
        Some(&install),
        true,
    );
    assert!(trace
        .unsound
        .iter()
        .any(|why| why.contains("changed stoop's runtime hooks")));

    let mut trace = Trace::default();
    apply(
        &mut trace,
        Collected::default(),
        &ignore(),
        &fixture.0,
        &fixture.0,
        Some(&install),
        false,
    );
    assert!(trace
        .unsound
        .iter()
        .any(|why| why.contains("changed stoop's runtime hooks")));
}

#[test]
fn received_descriptors_require_intact_install_leases() {
    let fixture = Fixture::new();
    fixture.file("install/hook");
    let install = fixture.0.join("install");
    let inodes = install_inodes(&install).unwrap();
    for (received, unknown, leases, expected) in [
        (true, false, Leases::Trusted, None),
        (
            true,
            false,
            Leases::Unproven(Unleased::Failed),
            Some("could not lease"),
        ),
        (
            true,
            false,
            Leases::Unproven(Unleased::Unidentified),
            Some("could not identify the filesystem"),
        ),
        (
            true,
            false,
            Leases::Unproven(Unleased::Filesystem("overlay".into())),
            Some("were on overlay"),
        ),
        (
            false,
            false,
            Leases::Unproven(Unleased::Filesystem("overlay".into())),
            None,
        ),
        (false, false, Leases::Unproven(Unleased::Unidentified), None),
        (true, false, Leases::Broken, Some("opened for writing")),
        (false, false, Leases::Broken, Some("opened for writing")),
        (
            true,
            true,
            Leases::Trusted,
            Some("changed stoop's runtime hooks"),
        ),
    ] {
        let mut trace = Trace::default();
        trace.footprint.received_descriptors = received;
        trace.footprint.unknown = unknown;
        apply_pinned(
            &mut trace,
            Collected::default(),
            &ignore(),
            &fixture.0,
            &fixture.0,
            InstallCheck {
                path: Some(&install),
                intact: true,
                inodes: Some(&inodes),
                leases: leases.clone(),
            },
            None,
        );
        match expected {
            Some(reason) => assert!(
                trace.unsound.iter().any(|item| item.contains(reason)),
                "{received} {unknown} {leases:?}: {:?}",
                trace.unsound
            ),
            None => assert!(trace.unsound.is_empty(), "{:?}", trace.unsound),
        }
    }
}

#[cfg(unix)]
#[test]
fn physical_aliases_and_same_parent_inodes_are_covered_but_other_parents_are_not() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    let input = fixture.file("actual/input");
    let hardlink = fixture.0.join("actual/hardlink");
    fs::hard_link(&input, &hardlink).unwrap();
    fs::create_dir(fixture.0.join("other")).unwrap();
    let other = fixture.0.join("other/hardlink");
    fs::hard_link(&input, &other).unwrap();
    symlink(fixture.0.join("actual"), fixture.0.join("alias")).unwrap();
    let mut trace = Trace::default();
    trace.touched.insert(input, Touch::default());
    let files = vec![
        event(fixture.0.join("alias/input"), true),
        event(hardlink, true),
        event(other.clone(), true),
    ];
    apply(
        &mut trace,
        Collected {
            files,
            ..Collected::default()
        },
        &ignore(),
        &fixture.0,
        &fixture.0,
        None,
        true,
    );
    assert_eq!(trace.unsound.len(), 1, "{:?}", trace.unsound);
    assert!(trace.unsound[0].contains(&other.display().to_string()));
}

#[cfg(unix)]
#[test]
fn followed_write_alias_into_install_refuses_the_recording() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    let hook = fixture.file("ignored/install/hook");
    let install = fixture.0.join("ignored/install");
    let alias = fixture.0.join("alias");
    symlink(&hook, &alias).unwrap();
    let mut trace = Trace::default();
    // Followed writes are tracked separately and deliberately omitted from written.
    trace.file_command_writes.insert(alias.clone());
    trace.touched.insert(alias, Touch::default());
    apply(
        &mut trace,
        Collected::default(),
        &ignore(),
        &fixture.0,
        &fixture.0,
        Some(&install),
        true,
    );
    assert!(trace
        .unsound
        .iter()
        .any(|why| why.contains("changed stoop's runtime hooks")));
}

#[cfg(unix)]
#[test]
fn recorded_write_footprint_refuses_after_the_alias_disappears() {
    let fixture = Fixture::new();
    let hook = fixture.file("ignored/install/hook");
    let install = fixture.0.join("ignored/install");
    let mut trace = Trace::default();
    trace
        .file_command_writes
        .insert(fixture.0.join("removed-alias"));
    trace.footprint.entries.insert(hook);
    apply(
        &mut trace,
        Collected::default(),
        &ignore(),
        &fixture.0,
        &fixture.0,
        Some(&install),
        true,
    );
    assert!(trace
        .unsound
        .iter()
        .any(|why| why.contains("changed stoop's runtime hooks")));
}

#[cfg(unix)]
#[test]
fn ignored_spelling_does_not_exempt_an_outside_referent() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    let missed = fixture.file("missed");
    fs::create_dir(fixture.0.join("ignored")).unwrap();
    symlink(&missed, fixture.0.join("ignored/link")).unwrap();
    let mut trace = Trace::default();
    apply(
        &mut trace,
        Collected {
            files: vec![
                event(fixture.0.join("ignored/link"), true),
                event(fixture.0.join("ignored/../missed"), true),
            ],
            ..Collected::default()
        },
        &ignore(),
        &fixture.0,
        &fixture.0,
        None,
        true,
    );
    assert_eq!(trace.unsound.len(), 2, "{:?}", trace.unsound);
}

#[cfg(unix)]
#[test]
fn removed_hard_link_write_to_install_inode_refuses_recording() {
    use std::os::unix::fs::MetadataExt;

    let fixture = Fixture::new();
    let hook = fixture.file("ignored/install/hook");
    let install = fixture.0.join("ignored/install");
    let alias = fixture.0.join("hardlink");
    fs::hard_link(&hook, &alias).unwrap();
    let metadata = fs::metadata(&alias).unwrap();
    let mut trace = Trace::default();
    trace
        .footprint
        .inodes
        .insert((metadata.dev(), metadata.ino()));
    trace.written.insert(alias.clone());
    fs::remove_file(alias).unwrap();
    apply(
        &mut trace,
        Collected::default(),
        &ignore(),
        &fixture.0,
        &fixture.0,
        Some(&install),
        true,
    );
    assert!(
        trace
            .unsound
            .iter()
            .any(|why| why.contains("changed stoop's runtime hooks")),
        "{:?}",
        trace.unsound
    );
}

use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

static SERIAL: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "stoop-shim-session-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        #[cfg(unix)]
        fn writable(path: &Path) {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(metadata) = fs::symlink_metadata(path) {
                if metadata.file_type().is_dir() {
                    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
                    if let Ok(entries) = fs::read_dir(path) {
                        for entry in entries.flatten() {
                            writable(&entry.path());
                        }
                    }
                }
            }
        }
        #[cfg(unix)]
        writable(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
#[test]
fn prediction_rejects_existing_invalid_home_and_runs_paths() {
    let fixture = Fixture::new();
    let home = fixture.0.join("home");
    assert!(predictable_home(&home));
    fs::write(&home, b"not a directory").unwrap();
    assert!(!predictable_home(&home));
    fs::remove_file(&home).unwrap();
    let session = Session::new_at(home.clone(), Vec::new()).unwrap();
    assert!(predictable_home(&home));
    drop(session);
    fs::remove_dir(home.join("runs")).unwrap();
    fs::write(home.join("runs"), b"not a directory").unwrap();
    assert!(!predictable_home(&home));
}

#[cfg(debug_assertions)]
#[test]
fn planned_hooks_match_injected_hooks_without_requiring_events() {
    use super::super::runtimes::{Asset, Skip};
    use std::collections::BTreeMap;

    fn no_assets() -> Vec<Asset> {
        Vec::new()
    }
    fn gated(context: &PlanCtx<'_>) -> Result<Vec<EnvEdit>, Skip> {
        if (context.get)(OsStr::new("STOOP_TEST_PLAN_GATE")).as_deref() == Some(OsStr::new("1")) {
            Ok(Vec::new())
        } else {
            Err(Skip("gate is off"))
        }
    }
    static GATED: Runtime = Runtime {
        id: "gated",
        default_on: false,
        windows: true,
        reason: "test hook",
        assets: no_assets,
        plan: gated,
        path_shims: &[],
    };
    let fixture = Fixture::new();
    let fake = super::super::runtimes::by_id("fake").unwrap();
    let stub = super::super::runtimes::by_id("bun").unwrap();
    let mut session = Session::new_at(fixture.0.join("home"), vec![stub, fake]).unwrap();
    let off = BTreeMap::from([("STOOP_TEST_PLAN_GATE".into(), "0".into())]);
    let on = BTreeMap::from([("STOOP_TEST_PLAN_GATE".into(), "1".into())]);
    let events = session.run.join("l0");
    assert_eq!(session.planned(&off), ["fake"]);
    assert_eq!(
        planned(
            &[&GATED, fake],
            &session.install,
            &events,
            &session.token,
            &off
        ),
        ["fake"]
    );
    assert_eq!(
        planned(
            &[&GATED, fake],
            &session.install,
            &events,
            &session.token,
            &on
        ),
        ["gated", "fake"]
    );
    assert!(!events.exists());

    let launch = session.launch().unwrap().unwrap();
    let mut trace = crate::trace::Trace::default();
    #[cfg(unix)]
    {
        trace.shim_activity = Some(Default::default());
    }
    launch.collect(
        &mut trace,
        &Ignore::new(&[], None, &[]),
        &fixture.0,
        &fixture.0,
    );
    assert_eq!(trace.shim_runtimes, ["fake"]);
    assert!(trace.unsound.is_empty(), "{:?}", trace.unsound);
}

#[test]
fn installation_is_reused_verified_and_rebuilt_without_editing_it_in_place() {
    let fixture = Fixture::new();
    let home = fixture.0.join("home");
    let mut first = Session::new_at(home.clone(), Vec::new()).unwrap();
    let original = first.install().to_owned();
    assert!(super::super::assets::verify(&original).is_ok());
    let second = Session::new_at(home, Vec::new()).unwrap();
    #[cfg(unix)]
    assert_eq!(second.install(), original);
    #[cfg(not(unix))]
    assert_ne!(second.install(), original);
    let marker = original.join("test/session-marker");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&original, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fs::write(&marker, b"changed").unwrap();
    assert!(super::super::assets::verify(&original).is_err());
    assert!(first.launch().unwrap().is_none());
    assert_ne!(first.install(), original);
    assert!(super::super::assets::verify(first.install()).is_ok());
    assert_eq!(fs::read(&marker).unwrap(), b"changed");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&original).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(first.install()).unwrap().permissions().mode() & 0o777,
            0o500
        );
    }
}

#[cfg(unix)]
#[test]
fn unsealed_published_install_is_rebuilt_without_in_place_repair() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new();
    let home = fixture.0.join("home");
    let first = Session::new_at(home.clone(), Vec::new()).unwrap();
    let original = first.install().to_owned();
    drop(first);
    fs::set_permissions(&original, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(super::super::assets::verify(&original).is_err());
    let second = Session::new_at(home.clone(), Vec::new()).unwrap();
    assert_ne!(second.install(), original);
    assert!(super::super::assets::verify(second.install()).is_ok());
    assert_eq!(
        fs::metadata(second.install()).unwrap().permissions().mode() & 0o777,
        0o500
    );
    assert_eq!(
        fs::metadata(&original).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let third = Session::new_at(home, Vec::new()).unwrap();
    assert_eq!(third.install(), second.install());
}

#[cfg(unix)]
#[test]
fn dangling_base_symlink_does_not_block_installation() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    let home = fixture.0.join("home");
    let session = Session::new_at(home.clone(), Vec::new()).unwrap();
    let base = session.install().to_path_buf();
    drop(session);
    super::super::assets::remove_install(&base).unwrap();
    symlink(fixture.0.join("missing"), &base).unwrap();
    let replacement = Session::new_at(home, Vec::new()).unwrap();
    assert_ne!(replacement.install(), base);
    assert!(fs::symlink_metadata(base).unwrap().file_type().is_symlink());
}

#[cfg(unix)]
#[test]
fn install_root_symlink_cannot_pass_verification() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    let session = Session::new_at(fixture.0.join("home"), Vec::new()).unwrap();
    let alias = fixture.0.join("install-alias");
    symlink(session.install(), &alias).unwrap();
    assert!(super::super::assets::verify(&alias).is_err());
}

#[cfg(unix)]
#[test]
fn install_publication_race_child() {
    let Some(home) = std::env::var_os("STOOP_TEST_INSTALL_PUBLISH_HOME") else {
        return;
    };
    let result = Session::new_at(PathBuf::from(home), Vec::new());
    let outcome = if result.is_ok() {
        "published"
    } else {
        "refused"
    };
    fs::write(
        std::env::var_os("STOOP_TEST_INSTALL_PUBLISH_RESULT").unwrap(),
        outcome,
    )
    .unwrap();
}

#[cfg(unix)]
#[test]
fn concurrent_install_replacement_never_seals_the_replacement() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};
    let fixture = Fixture::new();
    let home = fixture.0.join("home");
    super::super::assets::private_dir(&home).unwrap();
    let ready = fixture.0.join("publish-ready");
    let done = fixture.0.join("publish-done");
    let result = fixture.0.join("publish-result");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "shim::session::tests::install_publication_race_child",
        ])
        .env("STOOP_TEST_INSTALL_PUBLISH_HOME", &home)
        .env("STOOP_TEST_INSTALL_PUBLISH_READY", &ready)
        .env("STOOP_TEST_INSTALL_PUBLISH_DONE", &done)
        .env("STOOP_TEST_INSTALL_PUBLISH_RESULT", &result)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let started = Instant::now();
    let destination = loop {
        if let Ok(contents) = fs::read_to_string(&ready) {
            let path = PathBuf::from(contents);
            if path.parent() == Some(home.as_path())
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(install_name)
                && path.is_dir()
            {
                break path;
            }
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "publisher did not reach the checkpoint"
        );
        assert!(
            child.try_wait().unwrap().is_none(),
            "publisher exited early"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    let displaced = fixture.0.join("displaced-install");
    fs::rename(&destination, &displaced).unwrap();
    super::super::assets::private_dir(&destination).unwrap();
    fs::write(&done, b"continue").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "publisher failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read_to_string(result).unwrap(), "refused");
    assert_eq!(
        fs::metadata(destination).unwrap().permissions().mode() & 0o777,
        0o700,
        "publication sealed the replacement inode"
    );
}

#[test]
fn only_own_run_and_install_are_excluded() {
    let fixture = Fixture::new();
    let fake = super::super::runtimes::by_id("fake").unwrap();
    let mut session = Session::new_at(fixture.0.join("home"), vec![fake]).unwrap();
    let _launch = session.launch().unwrap().unwrap();
    let mut ignore = Ignore::new(&[], None, &[]);
    session.exclude(&mut ignore, &fixture.0);
    assert!(ignore.is_ignored(&to_key(&fixture.0, &session.run().join("l0/event"))));
    assert!(ignore.is_ignored(&to_key(
        &fixture.0,
        &session.install().join("test/session-marker")
    )));
    assert!(!ignore.is_ignored(&to_key(
        &fixture.0,
        &fixture.0.join("home/runs/other/event")
    )));
}

#[cfg(unix)]
#[test]
fn excluded_install_never_follows_a_replacement_to_ordinary_files() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let fixture = Fixture::new();
    let fake = super::super::runtimes::by_id("fake").unwrap();
    let mut session = Session::new_at(fixture.0.join("home"), vec![fake]).unwrap();
    let _launch = session.launch().unwrap().unwrap();
    let original = session.install().to_path_buf();
    fs::set_permissions(&original, fs::Permissions::from_mode(0o700)).unwrap();
    fs::rename(&original, fixture.0.join("old-install")).unwrap();
    let ordinary = fixture.0.join("ordinary");
    fs::create_dir(&ordinary).unwrap();
    fs::write(ordinary.join("input"), b"keep").unwrap();
    symlink(&ordinary, &original).unwrap();
    let mut ignore = Ignore::new(&[], None, &[]);
    session.exclude(&mut ignore, &fixture.0);
    assert!(!ignore.is_ignored(&to_key(&fixture.0, &ordinary.join("input"))));
    assert!(!ignore.is_ignored(&to_key(&fixture.0, &original.join("input"))));
}

#[test]
fn inactive_session_does_not_exclude_its_paths() {
    let fixture = Fixture::new();
    let mut session = Session::new_at(fixture.0.join("home"), Vec::new()).unwrap();
    assert!(session.launch().unwrap().is_none());
    let mut ignore = Ignore::new(&[], None, &[]);
    session.exclude(&mut ignore, &fixture.0);
    assert!(!ignore.is_ignored(&to_key(
        &fixture.0,
        &session.install().join("test/session-marker")
    )));
    assert!(!ignore.is_ignored(&to_key(&fixture.0, &session.run().join("input"))));
}

#[test]
fn session_removes_its_run_directory_on_drop() {
    let fixture = Fixture::new();
    let session = Session::new_at(fixture.0.join("home"), Vec::new()).unwrap();
    let run = session.run().to_owned();
    drop(session);
    assert!(!run.exists());
}

#[cfg(unix)]
#[test]
fn unsafe_existing_home_and_symlinks_are_rejected() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let fixture = Fixture::new();
    let home = fixture.0.join("home");
    fs::create_dir(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Session::new_at(home.clone(), Vec::new()).is_err());
    let link = fixture.0.join("link");
    symlink(home, &link).unwrap();
    assert!(Session::new_at(link, Vec::new()).is_err());
}

#[test]
fn tokens_are_distinct_and_hex_encoded() {
    let first = random_token().unwrap();
    let second = random_token().unwrap();
    assert_eq!(first.len(), 32);
    assert!(first.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_ne!(first, second);
}

#[test]
#[ignore]
fn core_setup_budget() {
    let fixture = Fixture::new();
    let home = fixture.0.join("home");
    drop(Session::new_at(home.clone(), Vec::new()).unwrap());
    let mut durations = Vec::with_capacity(50);
    for _ in 0..50 {
        let start = Instant::now();
        let session = Session::new_at(home.clone(), Vec::new()).unwrap();
        durations.push(start.elapsed());
        drop(session);
    }
    durations.sort_unstable();
    let median = durations[durations.len() / 2];
    println!("runtime hook session setup median: {median:?}");
    assert!(
        median <= Duration::from_millis(5),
        "session setup exceeded 5 ms median: {median:?}"
    );
}

#[test]
fn prune_keeps_live_installs_and_removes_them_after_the_last_run() {
    let fixture = Fixture::new();
    let home = fixture.0.join("home");
    let first = Session::new_at(home.clone(), Vec::new()).unwrap();
    let original = first.install().to_owned();
    let marker = original.join("test/session-marker");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fs::write(marker, b"changed").unwrap();
    let second = Session::new_at(home.clone(), Vec::new()).unwrap();
    let replacement = second.install().to_owned();
    assert_ne!(original, replacement);
    assert_eq!(prune_home(&home).unwrap(), 0);
    drop(first);
    #[cfg(unix)]
    {
        assert_eq!(prune_home(&home).unwrap(), 1);
        assert!(!original.exists());
        assert!(replacement.exists());
        drop(second);
        assert_eq!(prune_home(&home).unwrap(), 1);
        assert!(!replacement.exists());
    }
    #[cfg(not(unix))]
    {
        assert_eq!(prune_home(&home).unwrap(), 0);
        drop(second);
        assert_eq!(prune_home(&home).unwrap(), 0);
        assert!(original.exists());
        assert!(replacement.exists());
    }
}

#[cfg(unix)]
#[test]
fn prune_live_owner_child() {
    let Some(home) = std::env::var_os("STOOP_TEST_PRUNE_CHILD_HOME") else {
        return;
    };
    let ready = PathBuf::from(std::env::var_os("STOOP_TEST_PRUNE_CHILD_READY").unwrap());
    let done = ready.with_extension("done");
    let session = Session::new_at(PathBuf::from(home), Vec::new()).unwrap();
    let pending = ready.with_extension("tmp");
    fs::write(&pending, session.install().to_str().unwrap()).unwrap();
    fs::rename(&pending, &ready).unwrap();
    let started = Instant::now();
    while !done.exists() && started.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(done.exists());
    assert!(session.install().exists());
}

#[cfg(unix)]
#[test]
fn prune_preserves_live_install_across_home_aliases_in_separate_processes() {
    use std::os::unix::fs::symlink;
    use std::process::{Command, Stdio};

    let fixture = Fixture::new();
    let real = fixture.0.join("real");
    fs::create_dir(&real).unwrap();
    let alias = fixture.0.join("alias");
    symlink(&real, &alias).unwrap();
    let ready = fixture.0.join("ready");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "shim::session::tests::prune_live_owner_child"])
        .env("STOOP_TEST_PRUNE_CHILD_HOME", alias.join("home"))
        .env("STOOP_TEST_PRUNE_CHILD_READY", &ready)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let started = Instant::now();
    while !ready.exists() && started.elapsed() < Duration::from_secs(10) {
        assert!(
            child.try_wait().unwrap().is_none(),
            "child exited before publishing"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(ready.exists(), "child did not publish its session");
    let install = PathBuf::from(fs::read_to_string(&ready).unwrap());
    let result = prune_home(&fs::canonicalize(real.join("home")).unwrap());
    fs::write(ready.with_extension("done"), b"done").unwrap();
    let status = child.wait().unwrap();
    assert_eq!(result.unwrap(), 0);
    assert!(status.success());
    assert!(install.exists());
}

#[test]
fn prune_refuses_when_a_run_owner_is_unreadable() {
    let fixture = Fixture::new();
    let home = fixture.0.join("home");
    let session = Session::new_at(home.clone(), Vec::new()).unwrap();
    let install = session.install().to_owned();
    fs::write(session.run().join("owner"), b"invalid").unwrap();
    assert!(prune_home(&home).is_err());
    assert!(install.exists());
}

#[test]
fn prune_leaves_unpublished_install_shaped_directory_untouched() {
    let fixture = Fixture::new();
    let home = fixture.0.join("home");
    let session = Session::new_at(home.clone(), Vec::new()).unwrap();
    let installed = session.install().to_path_buf();
    let unrelated = home.join("v1-0123456789abcdef");
    fs::create_dir(&unrelated).unwrap();
    fs::write(unrelated.join("user-file"), b"keep").unwrap();
    drop(session);
    #[cfg(unix)]
    {
        assert_eq!(prune_home(&home).unwrap(), 1);
        assert!(!installed.exists());
    }
    #[cfg(not(unix))]
    {
        assert_eq!(prune_home(&home).unwrap(), 0);
        assert!(installed.exists());
    }
    assert_eq!(fs::read(unrelated.join("user-file")).unwrap(), b"keep");
}

#[test]
fn interrupted_run_staging_is_removed_without_touching_unknown_published_owners() {
    let fixture = Fixture::new();
    let home = fixture.0.join("home");
    let session = Session::new_at(home.clone(), Vec::new()).unwrap();
    drop(session);
    let runs = home.join("runs");
    let staged = runs.join(".run-0123456789abcdef0123456789abcdef");
    super::super::assets::private_dir(&staged).unwrap();
    fs::write(staged.join("owner"), b"partial").unwrap();
    let unknown = runs.join("0123456789abcdef0123456789abcdef");
    super::super::assets::private_dir(&unknown).unwrap();
    fs::write(unknown.join("owner"), b"partial").unwrap();
    let session = Session::new_at(home.clone(), Vec::new()).unwrap();
    assert!(!staged.exists());
    assert!(unknown.exists());
    assert!(prune_home(&home).is_err());
    drop(session);
}

#[cfg(unix)]
#[test]
fn interrupted_install_staging_preserves_live_and_unknown_owners() {
    let fixture = Fixture::new();
    let home = fixture.0.join("home");
    let session = Session::new_at(home.clone(), Vec::new()).unwrap();
    let live = home.join(".install-11111111111111111111111111111111");
    let stale = home.join(".install-22222222222222222222222222222222");
    super::super::assets::private_dir(&live).unwrap();
    super::super::assets::private_dir(&stale).unwrap();
    fs::write(stale.join("partial"), b"interrupted").unwrap();
    write_owner(session.run(), &live, std::slice::from_ref(&live)).unwrap();
    let next = Session::new_at(home.clone(), Vec::new()).unwrap();
    assert!(!stale.exists(), "stale staging tree was retained");
    assert!(live.exists(), "live owner's staging tree was removed");

    let unknown = home.join(".install-33333333333333333333333333333333");
    super::super::assets::private_dir(&unknown).unwrap();
    let unknown_run = home.join("runs/44444444444444444444444444444444");
    super::super::assets::private_dir(&unknown_run).unwrap();
    fs::write(unknown_run.join("owner"), b"incomplete").unwrap();
    let later = Session::new_at(home, Vec::new()).unwrap();
    assert!(
        unknown.exists(),
        "staging with an unknown owner was removed"
    );
    drop((session, next, later));
}

#[cfg(unix)]
#[test]
fn active_launch_removes_hostile_inherited_chain() {
    use std::process::Command;
    if std::env::var_os("STOOP_TEST_ACTIVE_CHAIN_CHILD").is_some() {
        let fixture = Fixture::new();
        let fake = super::super::runtimes::by_id("fake").unwrap();
        let mut session = Session::new_at(fixture.0.join("home"), vec![fake]).unwrap();
        let launch = session.launch().unwrap().unwrap();
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "test \"${STOOP_SHIM_CHAIN+set}\" != set"]);
        for edit in launch.edits() {
            match edit {
                EnvEdit::Set(key, value) => {
                    command.env(key, value);
                }
                EnvEdit::Unset(key) => {
                    command.env_remove(key);
                }
            }
        }
        assert!(command.status().unwrap().success());
        return;
    }
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "shim::session::tests::active_launch_removes_hostile_inherited_chain",
        ])
        .env("STOOP_TEST_ACTIVE_CHAIN_CHILD", "1")
        .env("STOOP_SHIM_CHAIN", "hostile")
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn missing_written_event_stream_refuses_recording() {
    let fixture = Fixture::new();
    let fake = super::super::runtimes::by_id("fake").unwrap();
    let mut session = Session::new_at(fixture.0.join("home"), vec![fake]).unwrap();
    let launch = session.launch().unwrap().unwrap();
    let missing = launch.events().join("1-0123456789abcdef.ndjson");
    fs::write(&missing, b"").unwrap();
    fs::remove_file(&missing).unwrap();
    let mut trace = crate::trace::Trace::default();
    trace.file_command_writes.insert(missing);
    launch.collect(
        &mut trace,
        &Ignore::new(&[], None, &[]),
        &fixture.0,
        &fixture.0,
    );
    assert!(
        trace.unsound.iter().any(|reason| reason.contains("event")),
        "{:?}",
        trace.unsound
    );
}

#[cfg(unix)]
#[test]
fn pinned_reader_refuses_empty_and_accepts_synchronous_stream_without_bye() {
    let fixture = Fixture::new();
    let fake = super::super::runtimes::by_id("fake").unwrap();
    let mut session = Session::new_at(fixture.0.join("home"), vec![fake]).unwrap();
    let launch = session.launch().unwrap().unwrap();
    let empty = launch.events().join("1-0123456789abcdef.ndjson");
    fs::write(&empty, b"").unwrap();
    assert_eq!(
        launch.read().problems,
        ["the event stream of process 1 has no opening record"]
    );
    fs::remove_file(empty).unwrap();
    let name = "2-0123456789abcdef.ndjson";
    let hello = format!(
        "{{\"t\":\"hello\",\"v\":1,\"run\":\"{}\",\"rt\":\"fake\",\"rtv\":\"1\",\"pid\":2,\"ppid\":0,\"inst\":\"0123456789abcdef\",\"sync\":true,\"seq\":0}}\n",
        launch.token
    );
    fs::write(launch.events().join(name), hello).unwrap();
    let result = launch.read();
    assert!(result.problems.is_empty(), "{:?}", result.problems);
    assert_eq!(result.evidence.hellos["fake"], 1);
    let mut trace = crate::trace::Trace::default();
    let mut activity = crate::trace::ShimActivity::default();
    let identities = activity.event_writes.entry(name.into()).or_default();
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = fs::metadata(launch.events().join(name)).unwrap();
        identities.insert((metadata.dev(), metadata.ino()));
    }
    #[cfg(not(target_os = "linux"))]
    let _ = identities;
    trace.shim_activity = Some(activity);
    trace.file_command_writes.insert(launch.events().join(name));
    launch.collect(
        &mut trace,
        &Ignore::new(&[], None, &[]),
        &fixture.0,
        &fixture.0,
    );
    assert!(trace.unsound.is_empty(), "{:?}", trace.unsound);
}

#[cfg(unix)]
fn write_hello_stream(launch: &LaunchShims, stream: &Path) {
    let hello = format!(
        "{{\"t\":\"hello\",\"v\":1,\"run\":\"{}\",\"rt\":\"fake\",\"rtv\":\"1\",\"pid\":1,\"ppid\":0,\"inst\":\"0123456789abcdef\",\"sync\":true,\"seq\":0}}\n",
        launch.token
    );
    fs::write(stream, hello).unwrap();
}

#[cfg(unix)]
#[test]
fn multiply_linked_event_stream_refuses_recording() {
    let fixture = Fixture::new();
    let fake = super::super::runtimes::by_id("fake").unwrap();
    let mut session = Session::new_at(fixture.0.join("home"), vec![fake]).unwrap();
    let launch = session.launch().unwrap().unwrap();
    let stream = launch.events().join("1-0123456789abcdef.ndjson");
    fs::write(&stream, b"").unwrap();
    fs::hard_link(&stream, fixture.0.join("outside-alias")).unwrap();
    let mut trace = crate::trace::Trace::default();
    trace.file_command_writes.insert(stream);
    launch.collect(
        &mut trace,
        &Ignore::new(&[], None, &[]),
        &fixture.0,
        &fixture.0,
    );
    assert!(
        trace.unsound.iter().any(|reason| reason.contains("link")),
        "{:?}",
        trace.unsound
    );
}

#[cfg(target_os = "linux")]
#[test]
fn collected_event_stream_requires_a_matching_traced_identity() {
    use std::os::unix::fs::MetadataExt;
    for case in ["untraced", "wrong-name", "wrong-inode"] {
        let fixture = Fixture::new();
        let fake = super::super::runtimes::by_id("fake").unwrap();
        let mut session = Session::new_at(fixture.0.join("home"), vec![fake]).unwrap();
        let launch = session.launch().unwrap().unwrap();
        let name = "1-0123456789abcdef.ndjson";
        let stream = launch.events().join(name);
        write_hello_stream(&launch, &stream);
        let metadata = fs::metadata(&stream).unwrap();
        let mut activity = crate::trace::ShimActivity::default();
        match case {
            "untraced" => {}
            "wrong-name" => {
                activity
                    .event_writes
                    .entry("2-0123456789abcdef.ndjson".into())
                    .or_default()
                    .insert((metadata.dev(), metadata.ino()));
            }
            "wrong-inode" => {
                activity
                    .event_writes
                    .entry(name.into())
                    .or_default()
                    .insert((0, 0));
            }
            _ => unreachable!(),
        }
        let mut trace = crate::trace::Trace {
            shim_activity: Some(activity),
            ..Default::default()
        };
        launch.collect(
            &mut trace,
            &Ignore::new(&[], None, &[]),
            &fixture.0,
            &fixture.0,
        );
        assert!(
            trace
                .unsound
                .iter()
                .any(|reason| reason.contains("identity")),
            "{case}: {:?}",
            trace.unsound
        );
        assert!(trace.shim_verified_root.is_none(), "{case}");
    }
}

#[cfg(unix)]
#[test]
fn destructive_and_unreconciled_shim_activity_refuses_recording() {
    use std::os::unix::fs::MetadataExt;
    // Identities are kept on Linux only, so the identity cases are Linux cases.
    let cases: &[&str] = if cfg!(target_os = "linux") {
        &["path", "inode", "write-identity", "uncertain"]
    } else {
        &["path", "uncertain"]
    };
    for &case in cases {
        let fixture = Fixture::new();
        let fake = super::super::runtimes::by_id("fake").unwrap();
        let mut session = Session::new_at(fixture.0.join("home"), vec![fake]).unwrap();
        let launch = session.launch().unwrap().unwrap();
        let name = "1-0123456789abcdef.ndjson";
        let stream = launch.events().join(name);
        write_hello_stream(&launch, &stream);
        let metadata = fs::metadata(&stream).unwrap();
        let mut activity = crate::trace::ShimActivity::default();
        match case {
            "path" => {
                activity.destructive_paths.insert(stream.clone());
            }
            "inode" => {
                activity
                    .destructive_inodes
                    .insert((metadata.dev(), metadata.ino()));
            }
            "write-identity" => {
                activity
                    .event_writes
                    .entry(name.into())
                    .or_default()
                    .insert((0, 0));
            }
            "uncertain" => activity.uncertain = true,
            _ => unreachable!(),
        }
        if case != "write-identity" {
            activity
                .event_writes
                .entry(name.into())
                .or_default()
                .insert((metadata.dev(), metadata.ino()));
        }
        let mut trace = crate::trace::Trace {
            shim_activity: Some(activity),
            ..Default::default()
        };
        trace.file_command_writes.insert(stream);
        // The tracer already holds a path reason. The hook's finding still leads.
        trace
            .unsound
            .push("a path changed while the command ran".into());
        launch.collect(
            &mut trace,
            &Ignore::new(&[], None, &[]),
            &fixture.0,
            &fixture.0,
        );
        let expected = match case {
            "path" | "inode" => "destructively changed runtime hook scratch",
            "write-identity" => "identity did not reconcile",
            "uncertain" => "scratch activity could not be inspected",
            _ => unreachable!(),
        };
        assert!(
            trace.unsound.iter().any(|reason| reason.contains(expected)),
            "{case}: {:?}",
            trace.unsound
        );
        if matches!(case, "path" | "inode") {
            assert!(
                trace.unsound[0].contains(expected),
                "{case}: {:?}",
                trace.unsound
            );
        }
        assert!(trace.shim_verified_root.is_none(), "{case}");
    }
}

#[cfg(unix)]
#[test]
fn reconciled_scratch_root_requires_linux_evidence() {
    use std::os::unix::fs::MetadataExt;
    let fixture = Fixture::new();
    let fake = super::super::runtimes::by_id("fake").unwrap();
    let mut session = Session::new_at(fixture.0.join("home"), vec![fake]).unwrap();
    let root = session.run().to_path_buf();
    let launch = session.launch().unwrap().unwrap();
    let name = "1-0123456789abcdef.ndjson";
    let stream = launch.events().join(name);
    write_hello_stream(&launch, &stream);
    let metadata = fs::metadata(&stream).unwrap();
    let mut activity = crate::trace::ShimActivity::default();
    activity
        .event_writes
        .entry(name.into())
        .or_default()
        .insert((metadata.dev(), metadata.ino()));
    let mut trace = crate::trace::Trace {
        shim_activity: Some(activity),
        ..Default::default()
    };
    trace.file_command_writes.insert(stream);
    launch.collect(
        &mut trace,
        &Ignore::new(&[], None, &[]),
        &fixture.0,
        &fixture.0,
    );
    assert!(trace.unsound.is_empty(), "{:?}", trace.unsound);
    if cfg!(target_os = "linux") {
        assert_eq!(trace.shim_verified_root, Some(root));
    } else {
        assert_eq!(trace.shim_verified_root, None);
    }
}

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

#[test]
fn installation_is_reused_verified_and_rebuilt_without_editing_it_in_place() {
    let fixture = Fixture::new();
    let home = fixture.0.join("home");
    let mut first = Session::new_at(home.clone(), Vec::new()).unwrap();
    let original = first.install().to_owned();
    assert!(super::super::assets::verify(&original).is_ok());
    let second = Session::new_at(home, Vec::new()).unwrap();
    assert_eq!(second.install(), original);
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

#[test]
fn only_own_run_and_install_are_excluded() {
    let fixture = Fixture::new();
    let session = Session::new_at(fixture.0.join("home"), Vec::new()).unwrap();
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
    assert_eq!(prune_home(&home).unwrap(), 1);
    assert!(!original.exists());
    assert!(replacement.exists());
    drop(second);
    assert_eq!(prune_home(&home).unwrap(), 1);
    assert!(!replacement.exists());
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

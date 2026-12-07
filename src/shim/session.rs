//! Per-user installs and per-command runtime evidence sessions.

use super::runtimes::{EnvEdit, PlanCtx, Runtime};
use crate::ignore::Ignore;
use crate::pathutil::to_key;
use ring::rand::{SecureRandom, SystemRandom};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub(crate) struct Session {
    home: PathBuf,
    install: PathBuf,
    installs: Vec<PathBuf>,
    exclusions: Vec<Exclusion>,
    run: PathBuf,
    token: String,
    runtimes: Vec<&'static Runtime>,
    next: u64,
    keep: bool,
    #[cfg(unix)]
    run_id: (u64, u64),
}

pub(crate) struct LaunchShims {
    install: PathBuf,
    install_inodes: std::collections::HashSet<(u64, u64)>,
    #[cfg(target_os = "linux")]
    leases: Result<super::lease::InstallLeases, super::compose::Unleased>,
    exclusions: Vec<Exclusion>,
    run: PathBuf,
    events: PathBuf,
    token: String,
    runtimes: Vec<&'static Runtime>,
    edits: Vec<EnvEdit>,
    #[cfg(unix)]
    run_id: (u64, u64),
    #[cfg(unix)]
    events_id: (u64, u64),
    #[cfg(unix)]
    events_directory: File,
}

#[derive(Clone)]
struct Exclusion {
    path: PathBuf,
    canonical: PathBuf,
    mode: u32,
    #[cfg(unix)]
    id: (u64, u64),
}

impl Exclusion {
    fn capture(path: &Path, mode: u32) -> Result<Self, String> {
        let metadata = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
        if !metadata.is_dir() {
            return Err("runtime hook exclusion is not a directory".into());
        }
        #[cfg(unix)]
        let id = {
            use std::os::unix::fs::MetadataExt;
            if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o7777 != mode {
                return Err("runtime hook exclusion has unsafe permissions".into());
            }
            (metadata.dev(), metadata.ino())
        };
        let canonical = fs::canonicalize(path).map_err(|error| error.to_string())?;
        let exclusion = Self {
            path: path.to_path_buf(),
            canonical,
            mode,
            #[cfg(unix)]
            id,
        };
        if !exclusion.valid() {
            return Err("runtime hook exclusion changed while opening".into());
        }
        Ok(exclusion)
    }

    fn valid(&self) -> bool {
        let Ok(metadata) = fs::symlink_metadata(&self.path) else {
            return false;
        };
        if !metadata.is_dir() || fs::canonicalize(&self.path).ok().as_ref() != Some(&self.canonical)
        {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o7777 == self.mode
                && (metadata.dev(), metadata.ino()) == self.id
        }
        #[cfg(not(unix))]
        {
            let _ = self.mode;
            true
        }
    }
}

pub(crate) fn random_token() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "cannot create a runtime hook token".to_string())?;
    let mut text = String::with_capacity(32);
    use std::fmt::Write as _;
    for byte in bytes {
        write!(&mut text, "{byte:02x}").expect("writing a string cannot fail");
    }
    Ok(text)
}

/// The home is chosen without touching the filesystem, so doctor can report it.
pub(crate) fn home_path() -> Result<PathBuf, String> {
    if let Some(value) = std::env::var_os("STOOP_SHIM_HOME") {
        return absolute_home(value.into());
    }
    if let Some(value) = std::env::var_os("XDG_DATA_HOME").filter(|value| !value.is_empty()) {
        return absolute_home(PathBuf::from(value).join("stoop/shims"));
    }
    #[cfg(unix)]
    if let Some(home) = std::env::var_os("HOME").filter(|value| !value.is_empty()) {
        return absolute_home(PathBuf::from(home).join(".local/share/stoop/shims"));
    }
    #[cfg(windows)]
    if let Some(home) = std::env::var_os("LOCALAPPDATA").filter(|value| !value.is_empty()) {
        return absolute_home(PathBuf::from(home).join("stoop/shims"));
    }
    #[cfg(unix)]
    let id = unsafe { libc::geteuid() }.to_string();
    #[cfg(not(unix))]
    let id = std::env::var("USERNAME").unwrap_or_else(|_| "user".into());
    #[cfg(not(unix))]
    let id = blake3::hash(id.as_bytes()).to_hex()[..16].to_owned();
    absolute_home(std::env::temp_dir().join(format!("stoop-{id}/shims")))
}

fn absolute_home(path: PathBuf) -> Result<PathBuf, String> {
    if path.is_absolute() && !path.as_os_str().is_empty() && path.to_str().is_some() {
        Ok(path)
    } else {
        Err("runtime hook home must be an absolute UTF-8 path".into())
    }
}

/// Predict the hooks a side-effect-free explain would inject.
pub(crate) fn predicted(overlay: &std::collections::BTreeMap<String, String>) -> Vec<&'static str> {
    let value = std::env::var_os("STOOP_SHIMS");
    let Ok(runtimes) = super::runtimes::select(value.as_deref(), false) else {
        return Vec::new();
    };
    if runtimes.is_empty() {
        return Vec::new();
    }
    let Ok(home) = home_path() else {
        return Vec::new();
    };
    if !predictable_home(&home) {
        return Vec::new();
    }
    let Ok(install) = super::assets::default_install(&home) else {
        return Vec::new();
    };
    let token = "00000000000000000000000000000000";
    let events = home.join("runs").join(token).join("l0");
    planned(&runtimes, &install, &events, token, overlay)
}

/// An existing invalid home cannot become a session without a user repair.
fn predictable_home(home: &Path) -> bool {
    fn valid_or_absent(path: &Path) -> bool {
        match fs::symlink_metadata(path) {
            Ok(_) => private_metadata(path).is_ok(),
            Err(error) => error.kind() == std::io::ErrorKind::NotFound,
        }
    }
    if !valid_or_absent(home) || !valid_or_absent(&home.join("runs")) {
        return false;
    }
    match fs::symlink_metadata(home.join(".session.lock")) {
        Ok(metadata) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                metadata.file_type().is_file()
                    && metadata.uid() == unsafe { libc::geteuid() }
                    && metadata.mode() & 0o7777 == 0o600
            }
            #[cfg(not(unix))]
            {
                metadata.file_type().is_file()
            }
        }
        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
    }
}

fn planned(
    runtimes: &[&'static Runtime],
    install: &Path,
    events: &Path,
    token: &str,
    overlay: &std::collections::BTreeMap<String, String>,
) -> Vec<&'static str> {
    let get = |name: &OsStr| {
        name.to_str()
            .and_then(|name| overlay.get(name))
            .map(std::ffi::OsString::from)
            .or_else(|| std::env::var_os(name))
    };
    let context = PlanCtx {
        install,
        events,
        token,
        get: &get,
    };
    runtimes
        .iter()
        .filter_map(|runtime| (runtime.plan)(&context).is_ok().then_some(runtime.id))
        .collect()
}

impl Session {
    pub(crate) fn new(runtimes: Vec<&'static Runtime>) -> Result<Self, String> {
        Self::new_at(home_path()?, runtimes)
    }

    fn new_at(home: PathBuf, runtimes: Vec<&'static Runtime>) -> Result<Self, String> {
        if let Some(parent) = home.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| format!("cannot create runtime hook parent: {error}"))?;
        }
        ensure_private(&home)?;
        let _lock = home_lock(&home)?;
        let runs = home.join("runs");
        ensure_private(&runs)?;
        clear_stale(&runs);
        clear_stale_install_staging(&home, &runs);
        let install = super::assets::ensure(&home)?;
        let token = random_token()?;
        let run = runs.join(&token);
        let staging = runs.join(format!(".run-{token}"));
        super::assets::private_dir(&staging)
            .map_err(|error| format!("cannot create runtime hook run: {error}"))?;
        let metadata = private_metadata(&staging)?;
        #[cfg(unix)]
        let run_id = {
            use std::os::unix::fs::MetadataExt;
            (metadata.dev(), metadata.ino())
        };
        #[cfg(not(unix))]
        let _ = metadata;
        let owner = serde_json::json!({"pid": std::process::id(), "install": install});
        let owner_path = staging.join("owner");
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let written = options
            .open(&owner_path)
            .and_then(|mut file| file.write_all(owner.to_string().as_bytes()));
        if let Err(error) = written {
            let _ = fs::remove_dir_all(&staging);
            return Err(format!("cannot write runtime hook owner: {error}"));
        }
        if fs::symlink_metadata(&run).is_ok() {
            let _ = fs::remove_dir_all(&staging);
            return Err("runtime hook run name is already occupied".into());
        }
        if let Err(error) = fs::rename(&staging, &run) {
            let _ = fs::remove_dir_all(&staging);
            return Err(format!("cannot publish runtime hook run: {error}"));
        }
        let keep = cfg!(debug_assertions)
            && std::env::var_os("STOOP_SHIM_KEEP_EVENTS").is_some_and(|v| v == "1");
        Ok(Self {
            home,
            installs: vec![install.clone()],
            exclusions: Vec::new(),
            install,
            run,
            token,
            runtimes,
            next: 0,
            keep,
            #[cfg(unix)]
            run_id,
        })
    }

    /// Determine which selected plans accept the environment without creating a launch.
    pub(crate) fn planned(
        &self,
        overlay: &std::collections::BTreeMap<String, String>,
    ) -> Vec<&'static str> {
        let events = self.run.join(format!("l{}", self.next));
        planned(&self.runtimes, &self.install, &events, &self.token, overlay)
    }

    /// Only paths pinned for the most recent active launch can be excluded.
    pub(crate) fn exclude(&self, ignore: &mut Ignore, root: &Path) {
        for exclusion in &self.exclusions {
            exclude_path(ignore, root, exclusion);
        }
    }

    pub(crate) fn install(&self) -> &Path {
        &self.install
    }

    pub(crate) fn run(&self) -> &Path {
        &self.run
    }

    /// Plans edits against the current process environment, including a unit overlay.
    pub(crate) fn launch(&mut self) -> Result<Option<LaunchShims>, String> {
        self.exclusions.clear();
        private_metadata(&self.home)?;
        let run_metadata = private_metadata(&self.run)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (run_metadata.dev(), run_metadata.ino()) != self.run_id {
                return Err("runtime hook run directory was replaced".into());
            }
        }
        #[cfg(not(unix))]
        let _ = run_metadata;
        if super::assets::verify(&self.install).is_err() {
            let _lock = home_lock(&self.home)?;
            if super::assets::verify(&self.install).is_err() {
                let install = super::assets::ensure(&self.home)?;
                let mut installs = self.installs.clone();
                if !installs.contains(&install) {
                    installs.push(install.clone());
                }
                write_owner(&self.run, &install, &installs)?;
                self.install = install;
                self.installs = installs;
            }
        }
        let events = self.run.join(format!("l{}", self.next));
        self.next = self
            .next
            .checked_add(1)
            .ok_or_else(|| "too many runtime hook launches".to_string())?;
        super::assets::private_dir(&events)
            .map_err(|error| format!("cannot create runtime hook events: {error}"))?;
        let events_metadata = private_metadata(&events)?;
        #[cfg(unix)]
        let events_id = {
            use std::os::unix::fs::MetadataExt;
            (events_metadata.dev(), events_metadata.ino())
        };
        #[cfg(unix)]
        let events_directory = {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            let directory = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&events)
                .map_err(|error| format!("cannot pin runtime hook events: {error}"))?;
            let metadata = directory.metadata().map_err(|error| error.to_string())?;
            if (metadata.dev(), metadata.ino()) != events_id {
                return Err("runtime hook evidence directory changed while opening".into());
            }
            directory
        };
        #[cfg(not(unix))]
        let _ = events_metadata;
        let get = |name: &OsStr| std::env::var_os(name);
        let context = PlanCtx {
            install: &self.install,
            events: &events,
            token: &self.token,
            get: &get,
        };
        let mut selected = Vec::new();
        let mut edits = super::env::private_control_edits();
        for runtime in &self.runtimes {
            match (runtime.plan)(&context) {
                Ok(plan) => {
                    selected.push(*runtime);
                    edits.extend(plan);
                }
                Err(reason) => eprintln!("stoop: runtime hook {} is off: {}", runtime.id, reason.0),
            }
        }
        if selected.is_empty() {
            let _ = fs::remove_dir(&events);
            return Ok(None);
        }
        let jvm_env = selected.iter().any(|runtime| runtime.id == "jvm-env");
        let path_mode = selected
            .iter()
            .any(|runtime| !runtime.path_shims.is_empty() && !(runtime.id == "jvm" && jvm_env));
        if path_mode {
            match super::env::prepend_path_list(&context, "PATH", &self.install.join("bin")) {
                Ok(edit) => edits.push(edit),
                Err(reason) => {
                    return Err(format!("cannot enable runtime PATH hooks: {}", reason.0))
                }
            }
        }
        edits.push(EnvEdit::Set(
            "STOOP_SHIM_EVENTS".into(),
            events.as_os_str().to_owned(),
        ));
        edits.push(EnvEdit::Set(
            "STOOP_SHIM_RUN".into(),
            self.token.clone().into(),
        ));
        let install_inodes = super::compose::install_inodes(&self.install)?;
        #[cfg(target_os = "linux")]
        let leases = super::lease::InstallLeases::acquire(&self.install, &install_inodes);
        let exclusions = vec![
            Exclusion::capture(&self.install, 0o500)?,
            Exclusion::capture(&self.run, 0o700)?,
        ];
        self.exclusions = exclusions.clone();
        Ok(Some(LaunchShims {
            install: self.install.clone(),
            install_inodes,
            #[cfg(target_os = "linux")]
            leases,
            exclusions,
            run: self.run.clone(),
            events,
            token: self.token.clone(),
            runtimes: selected,
            #[cfg(unix)]
            run_id: self.run_id,
            #[cfg(unix)]
            events_id,
            #[cfg(unix)]
            events_directory,
            edits,
        }))
    }
}

impl LaunchShims {
    pub(crate) fn edits(&self) -> &[EnvEdit] {
        &self.edits
    }

    pub(crate) fn exclude(&self, ignore: &mut Ignore, root: &Path) {
        for exclusion in &self.exclusions {
            exclude_path(ignore, root, exclusion);
        }
    }

    pub(crate) fn events(&self) -> &Path {
        &self.events
    }

    pub(crate) fn read(&self) -> super::events::Collected {
        self.read_with_streams().0
    }

    fn read_with_streams(
        &self,
    ) -> (
        super::events::Collected,
        std::collections::HashMap<std::ffi::OsString, (u64, u64)>,
    ) {
        let directories_valid = private_metadata(&self.run).and_then(|run| {
            let events = private_metadata(&self.events)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if (run.dev(), run.ino()) != self.run_id
                    || (events.dev(), events.ino()) != self.events_id
                {
                    return Err("runtime hook evidence directory was replaced".to_owned());
                }
            }
            #[cfg(not(unix))]
            let _ = (run, events);
            Ok(())
        });
        if let Err(problem) = directories_valid {
            return (
                super::events::Collected {
                    problems: vec![problem],
                    ..Default::default()
                },
                Default::default(),
            );
        }
        let runtime = |id: &str| {
            self.runtimes
                .iter()
                .find(|runtime| runtime.id == id)
                .map(|runtime| super::events::Runtime {
                    id: runtime.id,
                    reason: runtime.reason,
                })
        };
        #[cfg(unix)]
        {
            super::events::read_pinned(&self.events_directory, &self.token, runtime)
        }
        #[cfg(not(unix))]
        {
            (
                super::events::read(&self.events, &self.token, runtime),
                Default::default(),
            )
        }
    }

    pub(crate) fn collect(
        self,
        trace: &mut crate::trace::Trace,
        ignore: &Ignore,
        root: &Path,
        real_root: &Path,
    ) {
        trace.shim_runtimes = self.runtimes.iter().map(|runtime| runtime.id).collect();
        let intact = super::assets::verify(&self.install).is_ok();
        #[cfg(target_os = "linux")]
        let leases = match &self.leases {
            Ok(leases) => leases.state(),
            Err(problem) => super::compose::Leases::Unproven(problem.clone()),
        };
        #[cfg(not(target_os = "linux"))]
        let leases = super::compose::Leases::Unproven(super::compose::Unleased::Failed);
        let (mut events, streams) = self.read_with_streams();
        #[allow(unused_mut)]
        let mut scratch_verified = false;
        #[allow(unused_mut)]
        let mut destructive_found = false;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let canonical_events = self
                .exclusions
                .iter()
                .find(|exclusion| exclusion.path == self.run)
                .and_then(|exclusion| {
                    self.events
                        .file_name()
                        .map(|name| exclusion.canonical.join(name))
                });
            for path in trace.file_command_writes.iter().chain(trace.written.iter()) {
                let relative = path.strip_prefix(&self.events).ok().or_else(|| {
                    canonical_events
                        .as_ref()
                        .and_then(|events| path.strip_prefix(events).ok())
                });
                let Some(relative) = relative else { continue };
                let Some(name) = relative
                    .file_name()
                    .filter(|_| relative.components().count() == 1)
                else {
                    events
                        .problems
                        .push("event write had an ambiguous path".into());
                    continue;
                };
                let matches = streams.get(name).is_some_and(|identity| {
                    fs::symlink_metadata(path).is_ok_and(|metadata| {
                        metadata.is_file() && (metadata.dev(), metadata.ino()) == *identity
                    })
                });
                if !matches {
                    events
                        .problems
                        .push("a traced event file is missing or changed".into());
                }
            }
            if let Some(activity) = &trace.shim_activity {
                let destructive = !activity.destructive_paths.is_empty();
                #[cfg(target_os = "linux")]
                let destructive = {
                    let known_inodes = streams
                        .values()
                        .copied()
                        .chain([self.run_id, self.events_id])
                        .collect::<std::collections::HashSet<_>>();
                    destructive || !activity.destructive_inodes.is_disjoint(&known_inodes)
                };
                destructive_found = destructive;
                if activity.uncertain {
                    events
                        .problems
                        .push("runtime hook scratch activity could not be inspected".into());
                }
                #[cfg(target_os = "linux")]
                {
                    if streams.len() != activity.event_writes.len() {
                        events
                            .problems
                            .push("a collected event file lacks a traced identity".into());
                    }
                    for (name, identities) in &activity.event_writes {
                        if !streams.get(name).is_some_and(|identity| {
                            identities.len() == 1 && identities.contains(identity)
                        }) {
                            events
                                .problems
                                .push("a traced event file identity did not reconcile".into());
                        }
                    }
                    scratch_verified = events.problems.is_empty() && !destructive_found;
                }
                #[cfg(target_os = "macos")]
                {
                    // Identities are not captured on this platform, so the stream names must match.
                    if streams.len() != activity.event_writes.len()
                        || activity
                            .event_writes
                            .keys()
                            .any(|name| !streams.contains_key(name))
                    {
                        events
                            .problems
                            .push("traced event file names did not reconcile".into());
                    }
                }
            } else if cfg!(any(target_os = "linux", target_os = "macos")) {
                events
                    .problems
                    .push("runtime hook scratch activity is unavailable".into());
            }
        }
        #[cfg(not(unix))]
        {
            let _ = streams;
            if trace
                .file_command_writes
                .iter()
                .chain(trace.written.iter())
                .any(|path| path.starts_with(&self.events))
            {
                events
                    .problems
                    .push("a traced event file cannot be reconciled on this platform".into());
            }
        }
        let redact_paths = std::env::var_os("STOOP_REDACT_PATHS").is_some_and(|value| value == "1");
        let mut leading = beacon_problems(trace, redact_paths);
        if destructive_found {
            // The destructive act leads the refusal; the tracer's path reasons follow it.
            leading.push(super::events::refusal_for_display(
                "runtime hook evidence: a command destructively changed runtime hook scratch",
                redact_paths,
            ));
        }
        trace.unsound.splice(0..0, leading);
        #[cfg(unix)]
        if !streams.is_empty() || !events.problems.is_empty() || destructive_found {
            if let Some(problem) = events_filesystem_problem(&self.events_directory) {
                events.problems.push(problem);
            }
        }
        super::compose::apply_pinned(
            trace,
            events,
            ignore,
            root,
            real_root,
            super::compose::InstallCheck {
                path: Some(&self.install),
                intact,
                inodes: Some(&self.install_inodes),
                leases,
            },
            scratch_verified.then_some(self.run.as_path()),
        );
    }
}

fn beacon_problems(trace: &crate::trace::Trace, redact_paths: bool) -> Vec<String> {
    let mut names = trace
        .touched
        .keys()
        .filter_map(|path| {
            let name = path.file_name()?.to_string_lossy();
            name.strip_prefix(".stoop-hook-beacon-").map(str::to_owned)
        })
        .collect::<Vec<_>>();
    names.sort_unstable();
    names
        .into_iter()
        .map(|name| {
            let known = super::runtimes::all()
                .iter()
                .filter_map(|runtime| {
                    name.strip_prefix(runtime.id)
                        .and_then(|suffix| suffix.strip_prefix('-'))
                        .map(|kind| (runtime.id, kind))
                })
                .max_by_key(|(runtime, _)| runtime.len());
            let (runtime, kind) =
                known.unwrap_or_else(|| name.split_once('-').unwrap_or(("unknown", &name)));
            let runtime = if runtime.is_empty() {
                "unknown"
            } else {
                runtime
            };
            let problem = match kind {
                "controls" => format!("the {runtime} hook started without its run controls"),
                "declined" => format!("the {runtime} hook declined this runtime"),
                "start" => format!("the {runtime} hook could not start its event stream"),
                "lost" => format!("the {runtime} hook reported lost evidence"),
                _ => format!("the {runtime} hook reported lost evidence ({kind})"),
            };
            super::events::refusal_for_display(
                &format!("runtime hook evidence: {problem}"),
                redact_paths,
            )
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn supported_events_filesystem(name: &str) -> bool {
    matches!(
        name,
        "ext2" | "ext3" | "ext4" | "xfs" | "btrfs" | "tmpfs" | "overlayfs" | "f2fs"
    )
}

#[cfg(target_os = "macos")]
fn supported_events_filesystem(name: &str) -> bool {
    matches!(name, "apfs" | "hfs")
}

#[cfg(target_os = "linux")]
fn linux_events_filesystem(magic: u64) -> std::borrow::Cow<'static, str> {
    match magic {
        0xef53 => "ext4".into(),
        0x5846_5342 => "xfs".into(),
        0x9123_683e => "btrfs".into(),
        0x0102_1994 => "tmpfs".into(),
        0x794c_7630 => "overlayfs".into(),
        0xf2f5_2010 => "f2fs".into(),
        _ => format!("0x{magic:x}").into(),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn events_filesystem_problem(directory: &File) -> Option<String> {
    use std::os::fd::AsRawFd;

    // SAFETY: directory owns an open descriptor and statfs points to writable storage.
    let mut statfs: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(directory.as_raw_fd(), &mut statfs) } != 0 {
        return Some(format!(
            "runtime hook events filesystem could not be inspected: {}",
            std::io::Error::last_os_error()
        ));
    }
    #[cfg(target_os = "linux")]
    #[allow(clippy::unnecessary_cast)]
    let filesystem = linux_events_filesystem(statfs.f_type as u64);
    #[cfg(target_os = "macos")]
    let filesystem = {
        // SAFETY: fstatfs returns a NUL-terminated filesystem name in this field.
        let name = unsafe { std::ffi::CStr::from_ptr(statfs.f_fstypename.as_ptr()) };
        name.to_string_lossy()
    };
    (!supported_events_filesystem(&filesystem)).then(|| {
        format!(
            "runtime hook events are on {filesystem}, where a completed write can still be lost"
        )
    })
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn events_filesystem_problem(_directory: &File) -> Option<String> {
    Some("runtime hook events filesystem could not be identified".into())
}

#[cfg(test)]
mod collection_contract_tests {
    use super::*;

    #[test]
    fn beacons_refuse_by_basename_and_preserve_runtime_names() {
        let mut trace = crate::trace::Trace::default();
        for path in [
            "/private/tmp/hooks/.stoop-hook-beacon-node-controls",
            "/tmp/hooks/.stoop-hook-beacon-python-declined",
            "/tmp/hooks/.stoop-hook-beacon-fake-start",
            "/tmp/hooks/.stoop-hook-beacon-jvm-env-lost",
            "/tmp/hooks/.stoop-hook-beacon-fake-unrecognized",
            "/tmp/hooks/.stoop-hook-beacon-node-write-lost",
            "/tmp/hooks/.stoop-hook-beacon-jvm-env-unknown-kind",
            "/tmp/hooks/.stoop-hook-beacon-malformed",
            "/tmp/.stoop-hook-beacon-fake-lost/not-a-beacon",
        ] {
            trace.touched.insert(path.into(), Default::default());
        }
        let problems = beacon_problems(&trace, false);
        assert_eq!(problems.len(), 8);
        for expected in [
            "the node hook started without its run controls",
            "the python hook declined this runtime",
            "the fake hook could not start its event stream",
            "the jvm-env hook reported lost evidence",
            "the fake hook reported lost evidence (unrecognized)",
            "the node hook reported lost evidence (write-lost)",
            "the jvm-env hook reported lost evidence (unknown-kind)",
            "the unknown hook reported lost evidence (malformed)",
        ] {
            assert!(
                problems
                    .iter()
                    .any(|problem| problem == &format!("runtime hook evidence: {expected}")),
                "{problems:?}"
            );
        }
        let redacted = beacon_problems(&trace, true);
        assert!(redacted
            .iter()
            .all(|problem| problem == "runtime hook evidence: [details redacted]"));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn events_filesystem_allowlist_fails_closed() {
        #[cfg(target_os = "linux")]
        let supported = [
            "ext2",
            "ext3",
            "ext4",
            "xfs",
            "btrfs",
            "tmpfs",
            "overlayfs",
            "f2fs",
        ]
        .as_slice();
        #[cfg(target_os = "macos")]
        let supported = ["apfs", "hfs"].as_slice();
        for name in supported {
            assert!(supported_events_filesystem(name), "{name}");
        }
        for name in ["nfs", "fuse", "smbfs", "0x0", "", "APFS"] {
            assert!(!supported_events_filesystem(name), "{name}");
        }
        #[cfg(target_os = "linux")]
        assert!(!supported_events_filesystem("apfs"));
        #[cfg(target_os = "macos")]
        assert!(!supported_events_filesystem("tmpfs"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_events_filesystem_magic_maps_supported_types() {
        for magic in [
            0xef53,
            0x5846_5342,
            0x9123_683e,
            0x0102_1994,
            0x794c_7630,
            0xf2f5_2010,
        ] {
            assert!(
                supported_events_filesystem(&linux_events_filesystem(magic)),
                "{magic:x}"
            );
        }
        assert!(!supported_events_filesystem(&linux_events_filesystem(
            0x6969
        )));
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if self.keep {
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if !fs::symlink_metadata(&self.run).is_ok_and(|metadata| {
                metadata.file_type().is_dir() && (metadata.dev(), metadata.ino()) == self.run_id
            }) {
                return;
            }
        }
        let _ = fs::remove_dir_all(&self.run);
    }
}

fn exclude_path(ignore: &mut Ignore, root: &Path, exclusion: &Exclusion) {
    if !exclusion.valid() {
        return;
    }
    let mut roots = vec![root.to_path_buf()];
    if let Ok(real_root) = fs::canonicalize(root) {
        roots.push(real_root);
    }
    for path in [&exclusion.path, &exclusion.canonical] {
        if let Some(text) = path.to_str() {
            ignore.exclude_folder(text);
        }
        for root in &roots {
            ignore.exclude_folder(&to_key(root, path));
        }
    }
}

fn ensure_private(path: &Path) -> Result<(), String> {
    match super::assets::private_dir(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(format!("cannot create runtime hook directory: {error}")),
    }
    private_metadata(path).map(|_| ())
}

fn private_metadata(path: &Path) -> Result<fs::Metadata, String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("cannot inspect runtime hook directory: {error}"))?;
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err("runtime hook directory is not a real directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o7777 != 0o700 {
            return Err("runtime hook directory has unsafe ownership or permissions".into());
        }
    }
    Ok(metadata)
}

fn clear_stale(runs: &Path) {
    let Ok(entries) = fs::read_dir(runs) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if let Some(token) = name.strip_prefix(".run-") {
            if token.len() == 32 && token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                let path = entry.path();
                if private_metadata(&path).is_err() {
                    continue;
                }
                let owner = read_owner(&path.join("owner"))
                    .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                    .and_then(|value| value.get("pid").and_then(serde_json::Value::as_u64));
                if owner.is_none_or(pid_dead) {
                    let _ = fs::remove_dir_all(path);
                }
            }
            continue;
        }
        if name.len() != 32 || !name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        let path = entry.path();
        let Ok(metadata) = private_metadata(&path) else {
            continue;
        };
        let old = metadata
            .modified()
            .ok()
            .and_then(|at| SystemTime::now().duration_since(at).ok())
            .is_some_and(|elapsed| elapsed > Duration::from_secs(3600));
        if !old {
            continue;
        }
        let Some(bytes) = read_owner(&path.join("owner")) else {
            continue;
        };
        let Some(pid) = serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .and_then(|value| value.get("pid").and_then(serde_json::Value::as_u64))
        else {
            continue;
        };
        if !pid_dead(pid) {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if !private_metadata(&path)
                .is_ok_and(|now| (now.dev(), now.ino()) == (metadata.dev(), metadata.ino()))
            {
                continue;
            }
        }
        let _ = fs::remove_dir_all(path);
    }
}

/// The home lock excludes an active installer. Unknown run owners prevent cleanup.
fn clear_stale_install_staging(home: &Path, runs: &Path) {
    fn live_installs(runs: &Path) -> Option<std::collections::HashSet<std::ffi::OsString>> {
        let mut active = std::collections::HashSet::new();
        for entry in fs::read_dir(runs).ok()? {
            let path = entry.ok()?.path();
            private_metadata(&path).ok()?;
            let owner: serde_json::Value =
                serde_json::from_slice(&read_owner(&path.join("owner"))?).ok()?;
            let pid = owner.get("pid")?.as_u64()?;
            if pid_dead(pid) {
                continue;
            }
            let install = owner.get("install")?.as_str()?;
            active.insert(Path::new(install).file_name()?.to_owned());
            if let Some(installs) = owner.get("installs") {
                for install in installs.as_array()? {
                    active.insert(Path::new(install.as_str()?).file_name()?.to_owned());
                }
            }
        }
        Some(active)
    }

    let Some(active) = live_installs(runs) else {
        return;
    };
    let Ok(entries) = fs::read_dir(home) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(token) = name
            .to_str()
            .and_then(|name| name.strip_prefix(".install-"))
        else {
            continue;
        };
        if token.len() != 32
            || !token.bytes().all(|byte| byte.is_ascii_hexdigit())
            || active.contains(&name)
        {
            continue;
        }
        let path = entry.path();
        let Ok(metadata) = private_metadata(&path) else {
            continue;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if !private_metadata(&path)
                .is_ok_and(|now| (now.dev(), now.ino()) == (metadata.dev(), metadata.ino()))
            {
                continue;
            }
        }
        #[cfg(not(unix))]
        let _ = metadata;
        let _ = super::assets::remove_install(&path);
    }
}

fn read_owner(path: &Path) -> Option<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000);
    }
    let file = options.open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.file_type().is_file() || metadata.len() > 4096 {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(4097).read_to_end(&mut bytes).ok()?;
    (bytes.len() <= 4096).then_some(bytes)
}

fn pid_dead(pid: u64) -> bool {
    #[cfg(unix)]
    {
        let Ok(pid) = libc::pid_t::try_from(pid) else {
            return false;
        };
        if pid <= 0 {
            return false;
        }
        let result = unsafe { libc::kill(pid, 0) };
        result == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        // A portable process-liveness check is unavailable; retain unknown sessions.
        false
    }
}

fn home_lock(home: &Path) -> Result<File, String> {
    private_metadata(home)?;
    let path = home.join(".session.lock");
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000);
    }
    let file = options
        .open(&path)
        .map_err(|error| format!("cannot open runtime hook lock: {error}"))?;
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    if !metadata.file_type().is_file() {
        return Err("runtime hook lock is not a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o7777 != 0o600 {
            return Err("runtime hook lock has unsafe ownership or permissions".into());
        }
    }
    file.lock()
        .map_err(|error| format!("cannot lock runtime hook home: {error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let named = fs::symlink_metadata(&path).map_err(|error| error.to_string())?;
        if !named.file_type().is_file()
            || (named.dev(), named.ino()) != (metadata.dev(), metadata.ino())
        {
            return Err("runtime hook lock was replaced".into());
        }
    }
    Ok(file)
}

fn write_owner(run: &Path, install: &Path, installs: &[PathBuf]) -> Result<(), String> {
    let temporary = run.join(format!(".owner-{}", random_token()?));
    let owner = serde_json::json!({
        "pid": std::process::id(),
        "install": install,
        "installs": installs,
    });
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let result = options.open(&temporary).and_then(|mut file| {
        file.write_all(owner.to_string().as_bytes())?;
        fs::rename(&temporary, run.join("owner"))
    });
    if let Err(error) = result {
        let _ = fs::remove_file(temporary);
        return Err(format!("cannot update runtime hook owner: {error}"));
    }
    Ok(())
}

/// Remove only installations not referenced by any live or uncertain run.
pub(crate) fn prune() -> Result<usize, String> {
    prune_home(&home_path()?)
}

fn prune_home(home: &Path) -> Result<usize, String> {
    if !home.exists() {
        return Ok(0);
    }
    private_metadata(home)?;
    let _lock = home_lock(home)?;
    let runs = home.join("runs");
    let mut active = std::collections::BTreeSet::new();
    match fs::symlink_metadata(&runs) {
        Ok(_) => {
            private_metadata(&runs)?;
            clear_stale(&runs);
            for entry in fs::read_dir(&runs).map_err(|error| error.to_string())? {
                let entry = entry.map_err(|error| error.to_string())?;
                let path = entry.path();
                private_metadata(&path)?;
                let bytes = read_owner(&path.join("owner"))
                    .ok_or_else(|| "a runtime hook run has no readable owner".to_string())?;
                let owner: serde_json::Value = serde_json::from_slice(&bytes)
                    .map_err(|_| "a runtime hook run has an invalid owner".to_string())?;
                let pid = owner
                    .get("pid")
                    .and_then(serde_json::Value::as_u64)
                    .ok_or_else(|| "a runtime hook run has no valid owner pid".to_string())?;
                if pid_dead(pid) {
                    continue;
                }
                if let Some(installs) = owner.get("installs").and_then(serde_json::Value::as_array)
                {
                    for install in installs {
                        let install = install
                            .as_str()
                            .ok_or_else(|| "invalid runtime hook owner install".to_string())?;
                        let name = Path::new(install)
                            .file_name()
                            .and_then(OsStr::to_str)
                            .ok_or_else(|| "invalid runtime hook owner install".to_string())?;
                        active.insert(name.to_owned());
                    }
                } else {
                    let install = owner
                        .get("install")
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(|| "a runtime hook run has no install".to_string())?;
                    let name = Path::new(install)
                        .file_name()
                        .and_then(OsStr::to_str)
                        .ok_or_else(|| "invalid runtime hook owner install".to_string())?;
                    active.insert(name.to_owned());
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.to_string()),
    }
    let mut removed = 0;
    for entry in fs::read_dir(home).map_err(|error| error.to_string())? {
        let entry = entry.map_err(|error| error.to_string())?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !install_name(name) || active.contains(name) {
            continue;
        }
        let metadata = fs::symlink_metadata(entry.path()).map_err(|error| error.to_string())?;
        if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.uid() != unsafe { libc::geteuid() } {
                continue;
            }
        }
        if !super::assets::is_published(home, &entry.path(), &metadata) {
            continue;
        }
        super::assets::remove_install(&entry.path()).map_err(|error| error.to_string())?;
        fs::remove_file(home.join(".published").join(name)).map_err(|error| error.to_string())?;
        removed += 1;
    }
    Ok(removed)
}

fn install_name(name: &str) -> bool {
    let Some(name) = name.strip_prefix("v1-") else {
        return false;
    };
    let mut parts = name.split('-');
    let Some(hash) = parts.next() else {
        return false;
    };
    if hash.len() != 16 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return false;
    }
    match (parts.next(), parts.next()) {
        (None, None) => true,
        (Some(suffix), None) => {
            suffix.len() == 32 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
        }
        _ => false,
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;

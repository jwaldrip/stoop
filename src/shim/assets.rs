//! Immutable, content-addressed runtime hook installations.

use super::runtimes::{self, Asset};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

/// The manifest hashes both bundled bytes and the inputs to generated PATH scripts.
fn manifest() -> Result<(String, Vec<Asset>), String> {
    let mut assets = Vec::new();
    let mut hash = blake3::Hasher::new();
    hash.update(b"stoop runtime hooks v1\0");
    for runtime in runtimes::all() {
        for asset in (runtime.assets)() {
            assets.push(asset);
        }
        for shim in runtime.path_shims {
            hash.update(runtime.id.as_bytes());
            hash.update(&[0]);
            hash.update(shim.tool.as_bytes());
            hash.update(&[0]);
            for arg in shim.args {
                hash.update(arg.as_bytes());
                hash.update(&[0]);
            }
        }
    }
    #[cfg(test)]
    assets.push(Asset {
        path: "test/session-marker".into(),
        bytes: std::borrow::Cow::Borrowed(b"stoop session budget fixture"),
        executable: false,
    });
    assets.sort_by(|a, b| a.path.cmp(&b.path));
    let mut last = None;
    for asset in &assets {
        valid_relative(Path::new(&asset.path))?;
        if last == Some(asset.path.as_str()) {
            return Err("duplicate runtime hook asset".into());
        }
        last = Some(&asset.path);
        hash.update(asset.path.as_bytes());
        hash.update(&[0, u8::from(asset.executable)]);
        hash.update(&(asset.bytes.len() as u64).to_le_bytes());
        hash.update(&asset.bytes);
    }
    Ok((hash.finalize().to_hex()[..16].to_owned(), assets))
}

/// The first content-addressed location, without installing any files.
pub(crate) fn default_install(home: &Path) -> Result<PathBuf, String> {
    let (digest, _) = manifest()?;
    Ok(home.join(format!("v1-{digest}")))
}

fn expected(install: &Path, mut assets: Vec<Asset>) -> Result<Vec<Asset>, String> {
    for runtime in runtimes::all() {
        for shim in runtime.path_shims {
            let script = super::pathshim::render(shim, install).map_err(|why| why.0.to_owned())?;
            assets.push(Asset {
                path: format!("bin/{}", shim.tool),
                bytes: script.into_bytes().into(),
                executable: true,
            });
        }
    }
    assets.sort_by(|a, b| a.path.cmp(&b.path));
    if assets.windows(2).any(|pair| pair[0].path == pair[1].path) {
        return Err("duplicate runtime hook asset".into());
    }
    Ok(assets)
}

fn valid_relative(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err("invalid runtime hook asset path".into());
    }
    Ok(())
}

fn open_directory(path: &Path) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0200_0000 | 0x0020_0000);
    }
    let named = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if !named.file_type().is_dir() {
        return Err("runtime hook directory has the wrong type".into());
    }
    let file = options.open(path).map_err(|error| error.to_string())?;
    let opened = file.metadata().map_err(|error| error.to_string())?;
    if !same_inode(&named, &opened) || !opened.is_dir() {
        return Err("runtime hook directory changed while opening".into());
    }
    Ok(file)
}

fn same_inode(first: &fs::Metadata, second: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (first.dev(), first.ino()) == (second.dev(), second.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = (first, second);
        true
    }
}

fn inode_key(metadata: &fs::Metadata) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((metadata.dev(), metadata.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        None
    }
}

fn reusable(install: &Path, assets: &[Asset]) -> bool {
    fs::symlink_metadata(install)
        .ok()
        .and_then(|metadata| inode_key(&metadata))
        .is_some()
        && verify_with(install, assets).is_ok()
}

fn register_install(home: &Path, install: &Path, metadata: &fs::Metadata) -> Result<(), String> {
    let Some(identity) = inode_key(metadata) else {
        // Without a stable identity this install cannot be safely reused or pruned.
        return Ok(());
    };
    let records = home.join(".published");
    match private_dir(&records) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.to_string()),
    }
    validate_metadata(
        &fs::symlink_metadata(&records).map_err(|error| error.to_string())?,
        true,
        0o700,
    )?;
    let name = install
        .file_name()
        .ok_or("invalid runtime hook install name")?;
    let temporary = records.join(format!(".record-{}", super::session::random_token()?));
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
        write!(file, "{} {}", identity.0, identity.1)?;
        fs::rename(&temporary, records.join(name))
    });
    if let Err(error) = result {
        let _ = fs::remove_file(temporary);
        return Err(format!("cannot record runtime hook install: {error}"));
    }
    Ok(())
}

pub(crate) fn is_published(home: &Path, install: &Path, metadata: &fs::Metadata) -> bool {
    let Some((device, inode)) = inode_key(metadata) else {
        return false;
    };
    let Some(name) = install.file_name() else {
        return false;
    };
    let records = home.join(".published");
    if !fs::symlink_metadata(&records)
        .is_ok_and(|metadata| validate_metadata(&metadata, true, 0o700).is_ok())
    {
        return false;
    }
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
    let Ok(file) = options.open(records.join(name)) else {
        return false;
    };
    if !file.metadata().is_ok_and(|metadata| {
        validate_metadata(&metadata, false, 0o600).is_ok() && metadata.len() <= 64
    }) {
        return false;
    }
    let mut text = String::new();
    file.take(65).read_to_string(&mut text).is_ok() && text == format!("{device} {inode}")
}

#[cfg(unix)]
fn rename_in_home(home: &File, source: &Path, destination: &Path) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    let source = std::ffi::CString::new(source.file_name().unwrap().as_bytes())?;
    let destination = std::ffi::CString::new(destination.file_name().unwrap().as_bytes())?;
    let result = unsafe {
        libc::renameat(
            home.as_raw_fd(),
            source.as_ptr(),
            home.as_raw_fd(),
            destination.as_ptr(),
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(unix))]
fn rename_in_home(_home: &File, source: &Path, destination: &Path) -> io::Result<()> {
    fs::rename(source, destination)
}

#[cfg(all(test, unix))]
fn publication_checkpoint(destination: &Path) -> Result<(), String> {
    let Some(ready) = std::env::var_os("STOOP_TEST_INSTALL_PUBLISH_READY") else {
        return Ok(());
    };
    let done = std::env::var_os("STOOP_TEST_INSTALL_PUBLISH_DONE")
        .ok_or("missing install publication checkpoint")?;
    fs::write(&ready, destination.as_os_str().as_encoded_bytes())
        .map_err(|error| error.to_string())?;
    let start = std::time::Instant::now();
    while !Path::new(&done).exists() {
        if start.elapsed() > std::time::Duration::from_secs(10) {
            return Err("install publication checkpoint timed out".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    Ok(())
}

/// Use a verified existing install or construct another immutable install beside it.
pub(crate) fn ensure(home: &Path) -> Result<PathBuf, String> {
    let home_handle = open_directory(home)?;
    let home_metadata = home_handle.metadata().map_err(|error| error.to_string())?;
    let (digest, assets) = manifest()?;
    let base = home.join(format!("v1-{digest}"));
    if reusable(&base, &expected(&base, assets)?) {
        return Ok(base);
    }
    let prefix = format!("v1-{digest}-");
    for entry in fs::read_dir(home).map_err(|error| error.to_string())? {
        let entry = entry.map_err(|error| error.to_string())?;
        let name = entry.file_name();
        let Some(suffix) = name.to_str().and_then(|name| name.strip_prefix(&prefix)) else {
            continue;
        };
        if suffix.len() != 32 || !suffix.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        let candidate = entry.path();
        let (_, assets) = manifest()?;
        if reusable(&candidate, &expected(&candidate, assets)?) {
            return Ok(candidate);
        }
    }
    for attempt in 0..8 {
        let base_absent =
            fs::symlink_metadata(&base).is_err_and(|error| error.kind() == io::ErrorKind::NotFound);
        let destination = if attempt == 0 && base_absent {
            base.clone()
        } else {
            home.join(format!("v1-{digest}-{}", super::session::random_token()?))
        };
        let (_, assets) = manifest()?;
        let assets = expected(&destination, assets)?;
        let temporary = home.join(format!(".install-{}", super::session::random_token()?));
        match create_install(&temporary, &assets) {
            Ok(()) => {}
            Err(error) => {
                let _ = remove_install(&temporary);
                return Err(error);
            }
        }
        let staging = open_directory(&temporary)?;
        let staging_metadata = staging.metadata().map_err(|error| error.to_string())?;
        let named_home = fs::symlink_metadata(home).map_err(|error| error.to_string())?;
        if !named_home.is_dir() || !same_inode(&home_metadata, &named_home) {
            return Err("runtime hook home changed while installing".into());
        }
        // macOS 15 refuses to rename a 0500 directory (probe job 146027509745);
        // macOS 26 accepts it (probe job 146027510019). The caller holds the home
        // lock, so keep the staging root 0700 through rename, then seal and verify.
        // A crash before sealing leaves an invalid install that is rebuilt, not edited.
        match rename_in_home(&home_handle, &temporary, &destination) {
            Ok(()) => {
                let named =
                    fs::symlink_metadata(&destination).map_err(|error| error.to_string())?;
                if !named.is_dir() || !same_inode(&staging_metadata, &named) {
                    return Err("runtime hook install changed during publication".into());
                }
                #[cfg(all(test, unix))]
                publication_checkpoint(&destination)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    staging
                        .set_permissions(fs::Permissions::from_mode(0o500))
                        .map_err(|error| format!("cannot seal runtime hook install: {error}"))?;
                }
                verify_with(&destination, &assets)?;
                let named =
                    fs::symlink_metadata(&destination).map_err(|error| error.to_string())?;
                if !same_inode(&staging_metadata, &named) {
                    return Err("runtime hook install changed after publication".into());
                }
                register_install(home, &destination, &named)?;
                return Ok(destination);
            }
            Err(error) => {
                let _ = remove_install(&temporary);
                if reusable(&destination, &assets) {
                    return Ok(destination);
                }
                if error.kind() != io::ErrorKind::AlreadyExists && !destination.exists() {
                    return Err(format!("cannot install runtime hooks: {error}"));
                }
            }
        }
    }
    Err("cannot find a safe runtime hook install name".into())
}

pub(crate) fn verify(install: &Path) -> Result<(), String> {
    let (_, assets) = manifest()?;
    verify_with(install, &expected(install, assets)?)
}

fn create_install(path: &Path, assets: &[Asset]) -> Result<(), String> {
    private_dir(path).map_err(|error| format!("cannot create hook install: {error}"))?;
    let mut directories = BTreeSet::from([PathBuf::new()]);
    for asset in assets {
        let relative = Path::new(&asset.path);
        valid_relative(relative)?;
        let mut current = PathBuf::new();
        if let Some(parent) = relative.parent() {
            for part in parent.components() {
                current.push(part.as_os_str());
                if directories.insert(current.clone()) {
                    private_dir(&path.join(&current))
                        .map_err(|error| format!("cannot create hook folder: {error}"))?;
                }
            }
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let file_path = path.join(relative);
        let mut file = options
            .open(&file_path)
            .map_err(|error| format!("cannot create hook asset: {error}"))?;
        file.write_all(&asset.bytes)
            .map_err(|error| format!("cannot write hook asset: {error}"))?;
        set_mode(&file_path, if asset.executable { 0o500 } else { 0o400 })?;
    }
    for directory in directories
        .iter()
        .rev()
        .filter(|dir| !dir.as_os_str().is_empty())
    {
        set_mode(&path.join(directory), 0o500)?;
    }
    Ok(())
}

/// Remove an unpublished temporary folder or an install proved unused under the home lock.
pub(crate) fn remove_install(path: &Path) -> io::Result<()> {
    if !path.exists() {
        return Ok(());
    }
    fn writable(path: &Path) -> io::Result<()> {
        if fs::symlink_metadata(path)?.file_type().is_dir() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            }
            for entry in fs::read_dir(path)? {
                writable(&entry?.path())?;
            }
        }
        Ok(())
    }
    writable(path)?;
    fs::remove_dir_all(path)
}

fn verify_with(install: &Path, assets: &[Asset]) -> Result<(), String> {
    let root = open_directory(install)?;
    let root_metadata = root.metadata().map_err(|error| error.to_string())?;
    validate_metadata(&root_metadata, true, 0o500)?;
    let mut files = BTreeMap::new();
    let mut directories = BTreeSet::from([PathBuf::new()]);
    for asset in assets {
        let path = PathBuf::from(&asset.path);
        valid_relative(&path)?;
        for parent in path.ancestors().skip(1) {
            directories.insert(parent.to_path_buf());
        }
        if files.insert(path, asset).is_some() {
            return Err("duplicate runtime hook asset".into());
        }
    }
    let mut seen_files = BTreeSet::new();
    let mut seen_dirs = BTreeSet::new();
    let mut pending = vec![PathBuf::new()];
    while let Some(relative) = pending.pop() {
        if !directories.contains(&relative) || !seen_dirs.insert(relative.clone()) {
            return Err("unexpected runtime hook directory".into());
        }
        let directory = if relative.as_os_str().is_empty() {
            install.to_path_buf()
        } else {
            install.join(&relative)
        };
        validate_metadata(
            &fs::symlink_metadata(&directory).map_err(|error| error.to_string())?,
            true,
            0o500,
        )?;
        for entry in fs::read_dir(&directory).map_err(|error| error.to_string())? {
            let entry = entry.map_err(|error| error.to_string())?;
            let child = relative.join(entry.file_name());
            if directories.contains(&child) {
                pending.push(child);
            } else if let Some(asset) = files.get(&child) {
                if !seen_files.insert(child) {
                    return Err("duplicate runtime hook file".into());
                }
                verify_file(&entry.path(), asset)?;
            } else {
                return Err("unexpected runtime hook entry".into());
            }
        }
    }
    if seen_files.len() != files.len() || seen_dirs.len() != directories.len() {
        return Err("missing runtime hook entry".into());
    }
    let named = fs::symlink_metadata(install).map_err(|error| error.to_string())?;
    validate_metadata(&named, true, 0o500)?;
    if !same_inode(&root_metadata, &named) {
        return Err("runtime hook install changed while verifying".into());
    }
    Ok(())
}

fn verify_file(path: &Path, asset: &Asset) -> Result<(), String> {
    let named = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    validate_metadata(&named, false, if asset.executable { 0o500 } else { 0o400 })?;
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
    let mut file = options.open(path).map_err(|error| error.to_string())?;
    let before = file.metadata().map_err(|error| error.to_string())?;
    validate_metadata(&before, false, if asset.executable { 0o500 } else { 0o400 })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (named.dev(), named.ino()) != (before.dev(), before.ino()) {
            return Err("runtime hook asset changed while opening".into());
        }
    }
    if before.len() != asset.bytes.len() as u64 {
        return Err("runtime hook asset size changed".into());
    }
    let mut hasher = blake3::Hasher::new();
    let mut buffer = [0; 8192];
    let mut read = 0u64;
    let mut bounded = Read::take(&mut file, before.len().saturating_add(1));
    loop {
        let n = bounded
            .read(&mut buffer)
            .map_err(|error| error.to_string())?;
        if n == 0 {
            break;
        }
        read += n as u64;
        hasher.update(&buffer[..n]);
    }
    if read != before.len() {
        return Err("runtime hook asset changed while reading".into());
    }
    let after = file.metadata().map_err(|error| error.to_string())?;
    if before.len() != after.len() || hasher.finalize() != blake3::hash(&asset.bytes) {
        return Err("runtime hook asset content changed".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (
            before.dev(),
            before.ino(),
            before.mtime(),
            before.mtime_nsec(),
            before.ctime(),
            before.ctime_nsec(),
            before.mode(),
        ) != (
            after.dev(),
            after.ino(),
            after.mtime(),
            after.mtime_nsec(),
            after.ctime(),
            after.ctime_nsec(),
            after.mode(),
        ) {
            return Err("runtime hook asset changed during verification".into());
        }
    }
    Ok(())
}

fn validate_metadata(metadata: &fs::Metadata, directory: bool, mode: u32) -> Result<(), String> {
    let kind = metadata.file_type();
    if (directory && !kind.is_dir()) || (!directory && !kind.is_file()) || kind.is_symlink() {
        return Err("runtime hook entry has the wrong type".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o7777 != mode {
            return Err("runtime hook entry has unsafe ownership or permissions".into());
        }
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

pub(crate) fn private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)
    }
}

fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|error| error.to_string())?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

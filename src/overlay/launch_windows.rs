//! Windows SMB launcher support, requiring Windows build 26100 or later.

mod mapping;
mod process;
mod recovery;
mod runner;

pub(crate) use runner::{build_number, guard_main, launch, require_supported_build, sweep};

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PathMode {
    DriveLetter,
}

impl PathMode {
    pub(crate) fn policy_text(self) -> &'static [u8] {
        match self {
            Self::DriveLetter => b"windows-drive-letter\0",
        }
    }
}

pub(crate) const PATH_MODE: PathMode = PathMode::DriveLetter;

pub(crate) struct LaunchOutcome {
    pub(crate) status: std::process::ExitStatus,
    pub(crate) mode: PathMode,
}

#[link(name = "kernel32")]
extern "system" {
    fn CompareStringOrdinal(
        left: *const u16,
        left_len: i32,
        right: *const u16,
        right_len: i32,
        ignore_case: i32,
    ) -> i32;
}

fn same_component(left: &OsStr, right: &OsStr) -> bool {
    let left: Vec<u16> = left.encode_wide().collect();
    let right: Vec<u16> = right.encode_wide().collect();
    let (Ok(left_len), Ok(right_len)) = (i32::try_from(left.len()), i32::try_from(right.len()))
    else {
        return false;
    };
    unsafe { CompareStringOrdinal(left.as_ptr(), left_len, right.as_ptr(), right_len, 1) == 2 }
}

fn contains_root(parent: &Path, child: &Path) -> bool {
    let mut child = child.components();
    parent.components().all(|component| {
        child
            .next()
            .is_some_and(|other| same_component(component.as_os_str(), other.as_os_str()))
    })
}

fn validate_roots(roots: &[PathBuf]) -> io::Result<()> {
    if roots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no observed roots",
        ));
    }
    for (index, root) in roots.iter().enumerate() {
        if root
            .components()
            .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
            || std::fs::canonicalize(root)? != *root
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "observed root is not canonical",
            ));
        }
        for previous in &roots[..index] {
            if contains_root(previous, root) || contains_root(root, previous) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "observed roots overlap",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate_roots;

    #[test]
    fn rejects_duplicate_and_nested_roots() {
        let child = std::fs::canonicalize(std::env::current_dir().unwrap()).unwrap();
        let root = child.parent().unwrap().to_path_buf();
        assert!(validate_roots(&[root.clone(), root.clone()]).is_err());
        assert!(validate_roots(&[root.clone(), child.clone()]).is_err());
        assert!(validate_roots(&[child, root]).is_err());
    }

    #[test]
    fn drive_and_share_roots_report_why_overlay_cannot_start() {
        for root in [r"C:\", r"\\server\share\"] {
            let error = super::runner::sweep(&[root.into()]).unwrap_err();
            assert_eq!(
                error.to_string(),
                "checkout is a drive or share root, which the overlay cannot map yet"
            );
        }
    }

    fn check_loopback_smb(ipv6: bool) {
        use crate::overlay::smb::server::SmbServer;
        use crate::overlay::{Bind, Host, Server};
        use std::ffi::OsStr;
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
        use std::sync::Arc;

        let root = std::env::temp_dir().join(format!("stoop-smb-address-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("source.txt"), b"source").unwrap();
        let host: Arc<dyn Host> = Arc::new(
            crate::overlay::host_windows::WindowsHost::new(std::slice::from_ref(&root), [])
                .unwrap(),
        );
        let address = if ipv6 {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        let remote = if ipv6 {
            format!(
                r"\\{}\ovnfs",
                super::runner::random_name(&mut Vec::new()).unwrap()
            )
        } else {
            r"\\127.0.0.1\ovnfs".to_owned()
        };
        let mut server = SmbServer::start(
            Arc::clone(&host),
            Bind::Address(SocketAddr::from((address, 0))),
        )
        .unwrap();
        let port = server.endpoint().port.unwrap();
        let result = super::mapping::connect(
            OsStr::new("Z:"),
            OsStr::new(&remote),
            port,
            &server.endpoint().secret,
        )
        .and_then(|()| {
            let read = std::fs::read("Z:\\source.txt");
            let disconnected = super::mapping::disconnect(OsStr::new("Z:"), OsStr::new(&remote));
            let bytes = read?;
            disconnected?;
            if bytes != b"source" {
                return Err(std::io::Error::other("mapped file contents differ"));
            }
            Ok(())
        });
        eprintln!("SMB address probe {remote} port={port}: {result:?}");
        server.shutdown().unwrap();
        drop(server);
        drop(host);
        std::fs::remove_dir_all(root).unwrap();
        result.unwrap();
    }

    #[test]
    #[ignore = "requires the Windows SMB redirector"]
    fn maps_windows_loopback_smb() {
        check_loopback_smb(false);
    }

    #[test]
    #[ignore = "requires the Windows SMB redirector and IPv6 loopback"]
    fn maps_windows_ipv6_loopback_smb() {
        check_loopback_smb(true);
    }
}

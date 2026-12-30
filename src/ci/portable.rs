//! What stoop knows by itself about a pass that crosses platforms. Everything a
//! repository once had to declare about such a pass lives here or is read from
//! the leg's job.
use crate::gittree::{Entry, GitTree};

/// Bumped whenever the programs, native families or platform names below change,
/// so a planner refuses a pass recorded under other guards.
pub(super) const GUARDS: u32 = 2;

/// Programs a portable recording may start, besides the tools CI installs.
pub(super) const HOST_PROGRAMS: &[&str] = &[
    "bash",
    "/bin/bash",
    "/bin/sh",
    "env",
    "sed",
    "dirname",
    "basename",
    "uname",
    "cat",
    "head",
    "tail",
    "sha256sum",
    "mktemp",
    "rm",
    "mkdir",
    "/bin/mkdir",
    "cp",
    "/bin/cp",
];

/// The tools whose versions stoop reads from a job and checks: name, and the
/// command that prints the version on the recording machine.
pub(super) const TOOLS: &[(&str, &[&str])] = &[
    ("bun", &["bun", "--version"]),
    ("go", &["go", "env", "GOVERSION"]),
    ("node", &["node", "--version"]),
    ("pnpm", &["pnpm", "--version"]),
    ("python", &["python3", "--version"]),
];

/// The `x.y.z` in a version as a tool prints it or a job names it: `v22.1.0`,
/// `go1.24.0`, `Python 3.12.3` and `10.2.0` alike.
pub(super) fn exact_version(text: &str) -> Option<String> {
    let text = text.trim();
    let version = text
        .strip_prefix("Python ")
        .or_else(|| text.strip_prefix("go"))
        .or_else(|| text.strip_prefix('v'))
        .unwrap_or(text);
    let mut parts = version.split('.');
    let number = |part: Option<&str>| {
        part.is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    };
    (number(parts.next()) && number(parts.next()) && number(parts.next()) && parts.next().is_none())
        .then(|| version.to_owned())
}

/// Where a file names the platform it runs on, so its result may differ.
pub(super) const PLATFORM_NAMES: &str = r"process\.platform|process\.arch|\bos\.(?:platform|type|arch|release)\(|\bsys\.platform\b|\bplatform\.system\b|\bruntime\.GOOS\b|\buname\b|\bOSTYPE\b";

/// The same package built for `platform` (`linux/x86_64`), for the families
/// whose builds are one program compiled per platform.
pub(crate) fn sibling(package: &str, platform: &str) -> Option<String> {
    let (os, arch) = platform.split_once('/')?;
    let os = match os {
        "linux" => "linux",
        "macos" => "darwin",
        _ => return None,
    };
    let arch = match arch {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        _ => return None,
    };
    let libc = if os == "linux" { "-gnu" } else { "" };
    if package == "esbuild" || package.strip_prefix("@esbuild/").is_some_and(os_arch) {
        Some(format!("@esbuild/{os}-{arch}"))
    } else if package.strip_prefix("@rollup/rollup-").is_some_and(os_arch) {
        Some(format!("@rollup/rollup-{os}-{arch}{libc}"))
    } else {
        None
    }
}

/// `darwin-arm64`, `linux-x64-gnu` and the like.
fn os_arch(name: &str) -> bool {
    let mut parts = name.split('-');
    matches!(parts.next(), Some("darwin" | "linux" | "win32"))
        && matches!(parts.next(), Some("x64" | "arm64"))
        && matches!(parts.next(), None | Some("gnu" | "musl" | "msvc"))
        && parts.next().is_none()
}

/// Whether the committed lockfile installs `package` at `version`, so CI gets
/// the same release of the program the recording read.
pub(super) fn locked(tree: &mut GitTree, package: &str, version: &str) -> Result<bool, String> {
    for lockfile in ["pnpm-lock.yaml", "package-lock.json"] {
        let Some(Entry::Blob { oid, .. }) = tree.entry(lockfile) else {
            continue;
        };
        let oid = oid.clone();
        tree.ensure_present(std::slice::from_ref(&oid))
            .map_err(|e| e.0)?;
        let bytes = tree.blob_bounded(&oid, MAX_LOCKFILE).map_err(|e| e.0)?;
        let found = if lockfile == "pnpm-lock.yaml" {
            pnpm_locks(&String::from_utf8_lossy(&bytes), package, version)
        } else {
            serde_json::from_slice::<serde_json::Value>(&bytes).is_ok_and(|lock| {
                lock["packages"][format!("node_modules/{package}")]["version"] == version
            })
        };
        if found {
            return Ok(true);
        }
    }
    Ok(false)
}

const MAX_LOCKFILE: u64 = 64 * 1024 * 1024;

/// A package key of a pnpm lockfile, `'@scope/name@1.0.0':` or `name@1.0.0:`,
/// with or without the leading `/` of older formats.
fn pnpm_locks(text: &str, package: &str, version: &str) -> bool {
    let wanted = format!("{package}@{version}");
    text.lines().any(|line| {
        let Some(key) = line.strip_prefix("  ").and_then(|l| l.strip_suffix(':')) else {
            return false;
        };
        let key = key.trim_matches('\'');
        key.strip_prefix('/').unwrap_or(key) == wanted
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_exact_or_absent() {
        for (text, version) in [
            ("v22.24.0", Some("22.24.0")),
            ("go1.24.0", Some("1.24.0")),
            ("Python 3.12.3", Some("3.12.3")),
            ("10.25.0\n", Some("10.25.0")),
            ("22", None),
            ("22.x", None),
            ("^10.2.0", None),
        ] {
            assert_eq!(exact_version(text).as_deref(), version, "{text}");
        }
    }

    #[test]
    fn only_known_native_families_have_a_sibling() {
        for (package, sibling_of) in [
            ("esbuild", Some("@esbuild/linux-x64")),
            ("@esbuild/darwin-arm64", Some("@esbuild/linux-x64")),
            (
                "@rollup/rollup-darwin-arm64",
                Some("@rollup/rollup-linux-x64-gnu"),
            ),
            ("@esbuild/evil", None),
            ("fsevents", None),
            ("@swc/core-darwin-arm64", None),
        ] {
            assert_eq!(
                sibling(package, "linux/x86_64").as_deref(),
                sibling_of,
                "{package}"
            );
        }
        assert!(pnpm_locks(
            "packages:\n\n  '@esbuild/linux-x64@0.28.1':\n",
            "@esbuild/linux-x64",
            "0.28.1"
        ));
        assert!(pnpm_locks("  /esbuild@0.28.1:\n", "esbuild", "0.28.1"));
        assert!(!pnpm_locks(
            "  '@esbuild/linux-x64@0.28.10':\n",
            "@esbuild/linux-x64",
            "0.28.1"
        ));
    }
}

use super::*;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

const POLICY_MAX: u64 = 128 * 1024;
const CHECK_LIMITS: Limits = Limits {
    deadline: Duration::from_secs(60),
    listing_bytes: 16 * 1024 * 1024,
    refs: 256,
    blob_bytes: 64 * 1024 * 1024,
    total_bytes: 128 * 1024 * 1024,
};
static NEXT_REF: AtomicU64 = AtomicU64::new(0);

fn deadline() -> Result<Instant, String> {
    Instant::now()
        .checked_add(CHECK_LIMITS.deadline)
        .ok_or_else(|| Failure::Deadline(CHECK_LIMITS.deadline).to_string())
}

fn component(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.ends_with(".lock")
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

pub(super) fn oid(s: &str) -> bool {
    matches!(s.len(), 40 | 64)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn remote_name(remote: &Remote) -> Result<(), String> {
    if remote.remote.is_empty()
        || remote.remote.starts_with('-')
        || remote.remote.chars().any(char::is_control)
    {
        return Err("invalid remote".into());
    }
    // Git treats an unknown remote name as a path. A checkout can contain
    // such a directory; only accept a URL configured outside the tree.
    let setting = format!("remote.{}.url", remote.remote);
    let url = output(
        remote,
        Operation::LsRemote,
        deadline()?,
        &["config", "--local", "--get", &setting],
        16 * 1024,
    )
    .map_err(|_| "signed checks require a configured Git remote")?;
    if url.trim_ascii().is_empty() {
        return Err("signed checks require a configured Git remote".into());
    }
    Ok(())
}

fn check_prefix(tree: &str, name: &str) -> Result<String, String> {
    if !oid(tree) || !component(name) {
        return Err("invalid check reference".into());
    }
    Ok(format!("refs/stoop-checks/{tree}/{name}/"))
}

pub(super) fn output(
    remote: &Remote,
    op: Operation,
    until: Instant,
    args: &[&str],
    max: u64,
) -> Result<Vec<u8>, String> {
    run_git_inner(
        GitMode::Protected,
        remote,
        op,
        (until, CHECK_LIMITS.deadline),
        args,
        (false, true),
        |_, output| {
            let mut bytes = Vec::new();
            output
                .ok_or_else(|| Failure::Output(op).to_string())?
                .take(max + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| Failure::Output(op).to_string())?;
            if bytes.len() as u64 > max {
                return Err(Failure::ListingBytes(max).to_string());
            }
            Ok(bytes)
        },
    )
}

// Git checks connectivity against local refs even on --refetch. Make the
// existing object store readable during fetch only, never during admission.
pub(super) fn alternate(remote: &Remote, until: Instant) -> Result<std::ffi::OsString, String> {
    use std::os::unix::ffi::OsStringExt;
    let mut path = output(
        remote,
        Operation::CatFile,
        until,
        &[
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            "objects",
        ],
        16 * 1024,
    )?;
    if path.pop() != Some(b'\n') || !path.starts_with(b"/") || path.contains(&b':') {
        return Err("cannot isolate Git object storage".into());
    }
    Ok(std::ffi::OsString::from_vec(path))
}

fn listed(
    listing: &[u8],
    prefix: &str,
    exact: bool,
    max: usize,
    keep: impl Fn(&str) -> bool,
) -> Result<BTreeMap<String, String>, String> {
    let mut refs = BTreeMap::new();
    if listing.is_empty() {
        return Ok(refs);
    }
    let lines = listing
        .strip_suffix(b"\n")
        .ok_or_else(|| Failure::Listing.to_string())?;
    for line in lines.split(|b| *b == b'\n') {
        let tab = line
            .iter()
            .position(|b| *b == b'\t')
            .ok_or_else(|| Failure::Listing.to_string())?;
        let (id, name) = (&line[..tab], &line[tab + 1..]);
        if (exact && name != prefix.as_bytes()) || (!exact && !name.starts_with(prefix.as_bytes()))
        {
            continue;
        }
        let name = std::str::from_utf8(name).map_err(|_| Failure::Listing.to_string())?;
        let id = std::str::from_utf8(id).map_err(|_| Failure::Listing.to_string())?;
        if !keep(&name[prefix.len()..]) {
            continue;
        }
        if !oid(id)
            || (!exact && !component(&name[prefix.len()..]))
            || refs.insert(name.to_owned(), id.to_owned()).is_some()
        {
            return Err(Failure::Listing.to_string());
        }
        if refs.len() > max {
            return Err(Failure::ListingRefs(max).to_string());
        }
    }
    Ok(refs)
}

impl Remote {
    pub(crate) fn check_snapshot(
        &self,
        tree: &str,
        name: &str,
        keep: impl Fn(&str) -> bool,
    ) -> Result<Snapshot<'_>, String> {
        remote_name(self)?;
        let prefix = check_prefix(tree, name)?;
        let pattern = format!("{prefix}*");
        let until = deadline()?;
        let listing = output(
            self,
            Operation::LsRemote,
            until,
            &["ls-remote", "--refs", "--", &self.remote, &pattern],
            CHECK_LIMITS.listing_bytes,
        )?;
        let refs = listed(&listing, &prefix, false, CHECK_LIMITS.refs, keep)?;
        Ok(Snapshot {
            remote: self,
            refs,
            limits: CHECK_LIMITS,
            deadline: until,
            left: Cell::new(CHECK_LIMITS.total_bytes),
            secure: true,
        })
    }

    pub(crate) fn trusted_check_policy(&self, branch: &str) -> Result<Vec<u8>, String> {
        remote_name(self)?;
        if !branch.split('/').all(component) {
            return Err("invalid protected branch".into());
        }
        let branch_ref = format!("refs/heads/{branch}");
        let until = deadline()?;
        let listing = output(
            self,
            Operation::LsRemote,
            until,
            &["ls-remote", "--refs", "--", &self.remote, &branch_ref],
            CHECK_LIMITS.listing_bytes,
        )?;
        let refs = listed(&listing, &branch_ref, true, 1, |_| true)?;
        let expected = refs
            .get(&branch_ref)
            .ok_or_else(|| "protected branch unavailable".to_string())?;
        let local_ref = format!(
            "refs/stoop-check-tmp/{}-{}",
            std::process::id(),
            NEXT_REF.fetch_add(1, AtomicOrdering::Relaxed)
        );
        let spec = format!("{branch_ref}:{local_ref}");
        run_git_inner(
            GitMode::Protected,
            self,
            Operation::Fetch,
            (until, CHECK_LIMITS.deadline),
            &[
                "-c",
                "gc.auto=0",
                "-c",
                "maintenance.auto=false",
                "fetch",
                "--quiet",
                "--no-tags",
                "--no-prune",
                "--no-recurse-submodules",
                "--no-write-fetch-head",
                "--refmap=",
                "--",
                &self.remote,
                &spec,
            ],
            (false, false),
            |_, _| Ok(()),
        )?;
        let result = (|| {
            let actual = output(
                self,
                Operation::CatFile,
                until,
                &["rev-parse", "--verify", &local_ref],
                128,
            )?;
            if actual != format!("{expected}\n").as_bytes() {
                return Err(Failure::Changed.to_string());
            }
            let kind = output(
                self,
                Operation::CatFile,
                until,
                &["cat-file", "-t", expected],
                16,
            )?;
            if kind != b"commit\n" {
                return Err("protected branch is not a commit".into());
            }
            let entry = output(
                self,
                Operation::LsTree,
                until,
                &["ls-tree", "-z", expected, "--", ".stoop-checks.toml"],
                512,
            )?;
            let entry = entry
                .strip_suffix(b"\0")
                .ok_or_else(|| "protected policy is missing or invalid".to_string())?;
            let entry =
                std::str::from_utf8(entry).map_err(|_| "invalid protected policy".to_string())?;
            let (header, path) = entry
                .split_once('\t')
                .ok_or_else(|| "invalid protected policy".to_string())?;
            let mut fields = header.split(' ');
            let mode = fields.next();
            let kind = fields.next();
            let blob = fields
                .next()
                .ok_or_else(|| "invalid protected policy".to_string())?;
            if !matches!(mode, Some("100644" | "100755"))
                || kind != Some("blob")
                || !oid(blob)
                || fields.next().is_some()
                || path != ".stoop-checks.toml"
            {
                return Err("protected policy is not a regular file".into());
            }
            output(
                self,
                Operation::CatFile,
                until,
                &["cat-file", "blob", blob],
                POLICY_MAX,
            )
        })();
        let cleanup = run_git_inner(
            GitMode::Protected,
            self,
            Operation::UpdateRef,
            (until, CHECK_LIMITS.deadline),
            &["update-ref", "-d", &local_ref],
            (false, false),
            |_, _| Ok(()),
        );
        match (result, cleanup) {
            (Ok(bytes), Ok(())) => Ok(bytes),
            (Err(e), _) | (_, Err(e)) => Err(e),
        }
    }

    pub(crate) fn publish_check(
        &self,
        tree: &str,
        name: &str,
        leaf: &str,
        bytes: &[u8],
    ) -> Result<(), String> {
        if !self.write {
            return Err("remote is read-only".into());
        }
        remote_name(self)?;
        let prefix = check_prefix(tree, name)?;
        let mut parts = leaf.split('-');
        let (key, timestamp, unique) = (
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
        );
        let hex16 = |s: &str| {
            s.len() == 16
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        if !hex16(key)
            || timestamp.is_empty()
            || !timestamp.bytes().all(|b| b.is_ascii_digit())
            || timestamp.parse::<u64>().is_err()
            || !hex16(unique)
            || parts.next().is_some()
        {
            return Err("invalid check evidence reference".into());
        }
        if bytes.len() as u64 > CHECK_LIMITS.blob_bytes {
            return Err(Failure::BlobBytes(CHECK_LIMITS.blob_bytes).to_string());
        }
        let until = deadline()?;
        let hash = run_git_inner(
            GitMode::Protected,
            self,
            Operation::HashObject,
            (until, CHECK_LIMITS.deadline),
            &["hash-object", "-w", "--stdin"],
            (true, true),
            |input, output| {
                let mut input =
                    input.ok_or_else(|| Failure::Output(Operation::HashObject).to_string())?;
                input
                    .write_all(bytes)
                    .map_err(|_| Failure::Output(Operation::HashObject).to_string())?;
                drop(input);
                let mut result = Vec::new();
                output
                    .ok_or_else(|| Failure::Output(Operation::HashObject).to_string())?
                    .take(129)
                    .read_to_end(&mut result)
                    .map_err(|_| Failure::Output(Operation::HashObject).to_string())?;
                Ok(result)
            },
        )?;
        let hash = std::str::from_utf8(&hash)
            .map_err(|_| Failure::Output(Operation::HashObject).to_string())?
            .strip_suffix('\n')
            .ok_or_else(|| Failure::Output(Operation::HashObject).to_string())?;
        if !oid(hash) {
            return Err(Failure::Output(Operation::HashObject).to_string());
        }
        let spec = format!("{hash}:{prefix}{leaf}");
        run_git_inner(
            GitMode::Protected,
            self,
            Operation::Push,
            (until, CHECK_LIMITS.deadline),
            &[
                "push",
                "--no-verify",
                "--no-follow-tags",
                "--recurse-submodules=no",
                "--no-mirror",
                "--",
                &self.remote,
                &spec,
            ],
            (false, false),
            |_, _| Ok(()),
        )
    }
}

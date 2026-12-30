//! Git transport for signed passes. Every operation runs in a private scratch
//! repository, so nothing is read from or written into the checkout, and one
//! deadline covers them all.
use super::checks::{oid, output};
use super::*;
use crate::signed::{MAX_POLICY, MAX_SEALED, REF_ROOT};
use std::collections::{BTreeMap, BTreeSet};

const LISTING_BYTES: u64 = 8 * 1024 * 1024;
const TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// The most one fetch of the default branch may write. It carries no file
/// contents unless the server ignores the filter.
const POLICY_PACK_BYTES: u64 = 32 * 1024 * 1024;

pub(crate) struct PassRemote {
    remote: Remote,
    scratch: crate::sys::CheckScratch,
    until: Cell<Instant>,
    budget: Duration,
    policy_limit: u64,
}

struct Listed {
    signer: String,
    key: String,
    time: u64,
    name: String,
    id: String,
}

/// `(signer, command key)` to its records as `(seconds, full ref, object id)`.
type ByKey = BTreeMap<(String, String), Vec<(u64, String, String)>>;

/// `<seconds>-<16 hex>`.
fn leaf_time(leaf: &str) -> Option<u64> {
    let (time, unique) = leaf.split_once('-')?;
    (unique.len() == 16 && unique.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| time.parse().ok())
        .flatten()
}

impl PassRemote {
    /// `header` is an `AUTHORIZATION:` value for github.com, passed only through the environment.
    pub(crate) fn open(
        url: &str,
        header: Option<String>,
        budget: Duration,
    ) -> Result<Self, String> {
        if url.is_empty() || url.starts_with('-') || url.chars().any(char::is_control) {
            return Err("invalid remote".into());
        }
        let scratch = crate::sys::CheckScratch::new()?;
        let remote = Remote {
            remote: url.to_owned(),
            repo: scratch.0.clone(),
            write: true,
            header,
        };
        let pass = Self {
            remote,
            scratch,
            until: Cell::new(Instant::now() + budget),
            budget,
            policy_limit: POLICY_PACK_BYTES,
        };
        pass.run(Operation::UpdateRef, &["init", "--quiet", "--bare", "."])?;
        Ok(pass)
    }

    fn run(&self, op: Operation, args: &[&str]) -> Result<(), String> {
        self.run_as(GitMode::Protected, op, args)
    }

    fn run_as(&self, mode: GitMode<'_>, op: Operation, args: &[&str]) -> Result<(), String> {
        run_git_inner(
            mode,
            &self.remote,
            op,
            (self.until.get(), self.budget),
            args,
            (false, false),
            |_, _| Ok(()),
        )
    }

    fn read(&self, op: Operation, args: &[&str], max: u64) -> Result<Vec<u8>, String> {
        output(&self.remote, op, self.until.get(), args, max)
    }

    /// A file at the tip of the remote's default branch; `None` when it has none.
    pub(crate) fn default_branch_file(&self, path: &str) -> Result<Option<Vec<u8>>, String> {
        let url = self.remote.remote.as_str();
        let head = self.read(
            Operation::LsRemote,
            &["ls-remote", "--symref", "--", url, "HEAD"],
            LISTING_BYTES,
        )?;
        let branch = std::str::from_utf8(&head)
            .ok()
            .and_then(|text| text.lines().next())
            .and_then(|line| line.strip_prefix("ref: ")?.strip_suffix("\tHEAD"))
            .filter(|name| name.starts_with("refs/heads/"))
            .ok_or("the remote has no default branch")?;
        self.run_as(
            GitMode::Capped(self.policy_limit),
            Operation::Fetch,
            &[
                "fetch",
                "--quiet",
                "--no-tags",
                "--keep",
                "--depth=1",
                "--filter=blob:none",
                "--",
                url,
                branch,
            ],
        )?;
        let entry = self.read(
            Operation::LsTree,
            &["ls-tree", "-z", "FETCH_HEAD", "--", path],
            512,
        )?;
        if entry.is_empty() {
            return Ok(None);
        }
        let blob = std::str::from_utf8(&entry)
            .ok()
            .and_then(|entry| entry.strip_suffix('\0'))
            .and_then(|entry| entry.split_once('\t'))
            .filter(|(_, name)| *name == path)
            .and_then(|(header, _)| header.strip_prefix("100644 blob "))
            .filter(|id| oid(id))
            .ok_or_else(|| format!("the default branch's {path} is not a regular file"))?
            .to_owned();
        // A server that ignored the filter already sent it.
        if self
            .read(Operation::CatFile, &["cat-file", "-e", &blob], 0)
            .is_err()
        {
            self.run_as(
                GitMode::Capped(self.policy_limit),
                Operation::Fetch,
                &[
                    "fetch",
                    "--quiet",
                    "--no-tags",
                    "--keep",
                    "--depth=1",
                    "--",
                    url,
                    &blob,
                ],
            )?;
        }
        self.read(
            Operation::CatFile,
            &["cat-file", "blob", &blob],
            MAX_POLICY as u64,
        )
        .map(Some)
    }

    /// The refs under `prefix`, `REF_ROOT` or one signer's below it, as
    /// `(signer, command key, seconds, full ref, object id)`.
    fn listed(&self, prefix: &str) -> Result<Vec<Listed>, String> {
        let listing = self.read(
            Operation::LsRemote,
            &[
                "ls-remote",
                "--refs",
                "--",
                &self.remote.remote,
                &format!("{prefix}*"),
            ],
            LISTING_BYTES,
        )?;
        let listing = std::str::from_utf8(&listing).map_err(|_| Failure::Listing.to_string())?;
        Ok(listing
            .lines()
            .filter_map(|line| {
                let (id, name) = line.split_once('\t')?;
                let mut parts = name.strip_prefix(REF_ROOT)?.split('/');
                let (signer, key, leaf) = (parts.next()?, parts.next()?, parts.next()?);
                let time = leaf_time(leaf)?;
                (oid(id) && parts.next().is_none()).then(|| Listed {
                    signer: signer.to_owned(),
                    key: key.to_owned(),
                    time,
                    name: name.to_owned(),
                    id: id.to_owned(),
                })
            })
            .collect())
    }

    pub(crate) fn count(&self, signer: &str) -> Result<usize, String> {
        self.listed(&format!("{REF_ROOT}{signer}/"))
            .map(|refs| refs.len())
    }

    /// Whether this signer has published a record of this command.
    pub(crate) fn recorded(&self, signer: &str, key: &str) -> Result<bool, String> {
        self.renew();
        self.listed(&format!("{REF_ROOT}{signer}/{key}/"))
            .map(|refs| !refs.is_empty())
    }

    /// The newest records of the wanted command keys, `per_key` of each signer,
    /// none older than `oldest`. `signers` is asked only when some ref matches,
    /// and limits them when it names any.
    pub(crate) fn records(
        &self,
        wanted: &BTreeSet<String>,
        oldest: u64,
        per_key: usize,
        signers: impl FnOnce() -> Result<Option<BTreeSet<String>>, String>,
    ) -> Result<Vec<(String, Vec<u8>)>, String> {
        let mut found = self.listed(REF_ROOT)?;
        found.retain(|r| r.time >= oldest && wanted.contains(&r.key));
        if found.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(signers) = signers()? {
            found.retain(|r| signers.contains(&r.signer));
        }
        let mut by_key = ByKey::new();
        for r in found {
            by_key
                .entry((r.signer, r.key))
                .or_default()
                .push((r.time, r.name, r.id));
        }
        let mut selected = BTreeMap::new();
        for mut refs in by_key.into_values() {
            refs.sort_by(|a, b| b.cmp(a));
            selected.extend(
                refs.into_iter()
                    .take(per_key)
                    .map(|(_, name, id)| (name, id)),
            );
        }
        let names: Vec<String> = selected.keys().cloned().collect();
        let snapshot = Snapshot {
            remote: &self.remote,
            refs: selected,
            limits: Limits {
                deadline: self.budget,
                listing_bytes: LISTING_BYTES,
                refs: names.len(),
                blob_bytes: MAX_SEALED as u64,
                total_bytes: TOTAL_BYTES,
            },
            deadline: self.until.get(),
            left: Cell::new(TOTAL_BYTES),
            secure: true,
        };
        let mut records = Vec::new();
        snapshot.fetch(&names, |name, bytes| {
            records.push((name.to_owned(), bytes.to_vec()));
            Ok(())
        })?;
        Ok(records)
    }

    /// Writing starts its own budget: the command that was recorded may have
    /// outlived the one this remote opened with, and its failure must still be
    /// published to cancel earlier passes.
    fn renew(&self) {
        self.until.set(Instant::now() + self.budget);
    }

    pub(crate) fn publish(&self, reference: &str, bytes: &[u8]) -> Result<(), String> {
        self.renew();
        let file = self.scratch.0.join("record");
        std::fs::write(&file, bytes).map_err(|e| e.to_string())?;
        let id = self.read(
            Operation::HashObject,
            &["hash-object", "-w", "--no-filters", "record"],
            128,
        )?;
        let id = std::str::from_utf8(&id)
            .ok()
            .map(str::trim_end)
            .filter(|id| oid(id))
            .ok_or_else(|| Failure::Output(Operation::HashObject).to_string())?;
        self.push(&[format!("{id}:{reference}")])
    }

    /// Delete this signer's own records that no policy can still accept.
    pub(crate) fn prune(&self, signer: &str, older_than: u64) -> Result<(), String> {
        self.renew();
        let stale: Vec<String> = self
            .listed(&format!("{REF_ROOT}{signer}/"))?
            .into_iter()
            .filter(|r| r.time < older_than)
            .take(50)
            .map(|r| format!(":{}", r.name))
            .collect();
        if stale.is_empty() {
            return Ok(());
        }
        self.push(&stale)
    }

    fn push(&self, specs: &[String]) -> Result<(), String> {
        let mut args = vec![
            "push",
            "--quiet",
            "--no-verify",
            "--no-follow-tags",
            "--recurse-submodules=no",
            "--no-mirror",
            "--",
            self.remote.remote.as_str(),
        ];
        args.extend(specs.iter().map(String::as_str));
        self.run(Operation::Push, &args)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_server_that_ignores_the_filter_cannot_fill_the_disk() {
        let dir = crate::sys::CheckScratch::new().unwrap();
        let origin = dir.0.to_str().unwrap();
        let git = |args: &[&str]| {
            assert!(std::process::Command::new("git")
                .arg("-C")
                .arg(origin)
                .args(["-c", "user.name=t", "-c", "user.email=t@t"])
                .args(args)
                .status()
                .unwrap()
                .success());
        };
        git(&["init", "--quiet", "-b", "main"]);
        std::fs::write(dir.0.join("policy"), "version = 1\n").unwrap();
        // Bytes that do not compress, so the pack is as large as the file.
        let mut block = [0_u8; 32];
        let noise: Vec<u8> = (0..16_384_u32)
            .flat_map(|i| {
                block = *blake3::hash(&i.to_le_bytes()).as_bytes();
                block
            })
            .collect();
        std::fs::write(dir.0.join("big"), noise).unwrap();
        git(&["add", "."]);
        git(&["commit", "--quiet", "-m", "one"]);
        let url = format!("file://{origin}");
        let mut remote = PassRemote::open(&url, None, Duration::from_secs(30)).unwrap();
        remote.policy_limit = 64 * 1024;
        assert!(remote.default_branch_file("policy").is_err());
        let remote = PassRemote::open(&url, None, Duration::from_secs(30)).unwrap();
        assert_eq!(
            remote.default_branch_file("policy").unwrap().as_deref(),
            Some(&b"version = 1\n"[..])
        );
        assert_eq!(remote.default_branch_file("absent").unwrap(), None);
    }

    #[test]
    fn a_result_is_published_after_the_opening_budget_ran_out() {
        let dir = crate::sys::CheckScratch::new().unwrap();
        let origin = dir.0.to_str().unwrap();
        assert!(std::process::Command::new("git")
            .args(["init", "--quiet", "--bare", origin])
            .status()
            .unwrap()
            .success());
        let remote = PassRemote::open(origin, None, Duration::from_secs(30)).unwrap();
        // The recorded command ran past it.
        remote.until.set(Instant::now());
        remote
            .publish("refs/stoop-passes/0123456789abcdef/x", b"failed")
            .unwrap();
    }
}

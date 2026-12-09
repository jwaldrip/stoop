# Overlay observer: design and slice plan

## Amendment (Jason, 2026-12-09): no confinement

Confinement is dropped on every OS. Where the spec below describes it, read as follows.

- The proof claim is: everything the command read through the observed view was recorded. Reads outside the observed roots, network, time and randomness are untracked by contract.
- Observed roots: the checkout, plus tool-cache roots taken from PATH (`~/.cargo`, `~/.npm`, `$RUNNER_TOOL_CACHE`), plus any `--root PATH`. Everything else is untracked.
- Linux: no `pivot_root` and no minimal `/dev`. The launcher unshares a mount namespace and a PID namespace. Neither restricts what the command may read: they exist only so teardown is unconditional, because when the namespace's init dies the kernel kills every descendant (setsid and daemonized children included) and destroys the private NFS mounts. It mounts the NFS export over the checkout path (and the other roots) before running the command as the caller's uid, with a fresh procfs inside the private mount namespace.
- macOS: no Seatbelt profile and no `sandbox_init`. Mount over the observed roots, with the watchdog below.
- Windows: no confinement gate. The command runs from a mapped SMB drive, with its working directory translated to the same relative location in that drive. The original checkout stays in place. Arguments and environment variables are unchanged, so absolute paths they contain can still refer to the unobserved host checkout. Tools that embed their working directory see the drive-letter path. The path mode is part of the proof's view hash.
- Unconditional teardown (section 7), the veto list, the `view` hash, and the `overlay-nfs` / `overlay-smb` observer kinds all stay. `confinement` in the provenance fields is dropped.

Everything else in the spec stands, including write-through (not copy-up), directory-handle host reads, SMB 2.1 with NTLMv2 and HMAC-SHA256 signing, no new crates, and the slice order.

The shared trait lives in `src/overlay/mod.rs`. Change a signature only in a change that updates every implementation.

## Spec

**Status:** this is a spec. I edited no files. Claims marked [INFERENCE] or "unproven" have not been checked against a running system.

## 1. Goal
`stoop run` runs one command inside a view of the host filesystem that stoop serves itself. Every path the command's process tree can reach is either recorded the first time it is touched, or refused the same way on every run. The result fills the existing `Trace` struct (src/trace/mod.rs:178-252), so `run.rs` and `proof.rs` keep building proofs the way they do now.

## 2. Corrections to the brief
- **Write through to the host; don't use a copy-on-write upper layer.** ovnfs keeps the source untouched until `apply` (copy-up in overlay/overlay.go:717-971, rename :1399-1631, whiteouts :1907-1965). A CI step is different: its writes have to land in the real checkout, including when it fails or is killed. Before the first change to any path, the server saves that path's prior state, then applies the write. That gives `build_priors` (run.rs:6283) exactly what it needs.
- **The host reader must use directory handles, not paths.** ovnfs reads the host by path (overlay/layer.go:20-33, hostops.go:294-309). On macOS and Windows stoop mounts over the very paths it serves, so the server would loop back into its own mount. On Linux this doesn't matter: the mount exists only inside the command's namespace, which the server never sees.
- **Use SMB 2.1, not 3.1.1.** ovnfs picks 3.1.1 (negotiate.go:69-83) and signs with AES-CMAC/GMAC (conn.go:698-716). Microsoft documents that Windows 11 24H2 and Server 2025 still accept dialect 2.0.2 by default and require signing; 2.x signs with HMAC-SHA256. Choosing 0x0210 means `ring` covers signing, with no AES, CMAC, SHA-512 preauth or key derivation. Unproven until slice S7 runs.
- **macOS needs AppleDouble handling (nfs/appledouble.go).** The macOS NFS client writes a `._name` file next to every new file (docs/platforms.md:55-61). With write-through, those would land in the checkout. The server keeps them in memory, never lists them, and never records them.
- **Attributes returned with directory listings are a soundness hole.** READDIRPLUS replies, and Windows' directory cache filled from QUERY_DIRECTORY, let the client answer a `stat` without asking the server. The fix is in §5.
- **The shim is not an observer.** It adds runtime-hook evidence on top of whichever observer runs (src/shim/mod.rs:1-24).
- **Windows `D:` (the Actions workspace) moves to ReFS on 2026-11-30**, per the runner-images readme. ReFS file IDs are 128-bit.

## 3. Use a crate or port from ovnfs
| Piece | Decision | Why |
|---|---|---|
| NFSv3, MOUNT, RPC/XDR | Port from ovnfs | nfsserve 0.11 and nfs3_server 0.12 are BSD-3-Clause (compatible), but both pull in tokio, async, anyhow and tracing, and neither has ovnfs's macOS client workarounds. |
| SMB2 | Port from ovnfs at dialect 2.1 | smb-server 0.12.2 (MIT) is 97k lines, needs tokio "full", async-trait, binrw, aes-gcm and cap-std, and was first published 2026-04-30. |
| NTLMv2 / SPNEGO | Port `smb/auth` (ntlm.go, spnego.go, md4.go). Write MD5 and HMAC-MD5 by hand and test them against the RFC 1321 and RFC 2104 vectors. HMAC-SHA256 comes from `ring`. Don't offer key exchange, so no RC4 is needed. | The `sspi` crate is heavy. Whether Windows clients accept a session without key exchange is unproven until S7. |
| Win32 calls | Add `windows-sys` 0.52 as a direct dependency | It is already in Cargo.lock through ring 0.17.14, so no new crate enters the build. |
| macOS Seatbelt | FFI to `sandbox_init` | No crate needed. |

**Net: no new crates.**

## 4. The ovnfs code to port
**NFS (about 4.4k Go lines kept or adapted):**
- rpc.go:325-417 (framing, AUTH_NONE/AUTH_SYS) and :497-522 (dispatch, with the v4 branch removed)
- xdr.go:9-177
- mount.go:3-55: MNT succeeds only for a per-run secret path
- v3.go:16-297: drop the recall hooks
- v3file.go: WRITE at :416 replies FILE_SYNC
- v3ns.go: MKNOD at :309 creates FIFOs and sockets only
- v3dir.go:8-206: READDIRPLUS returns NOTSUPP
- v3attr.go:313-374
- attr.go:249-305: 64-byte handles, keeping `fhSpread` (:257-276) for the macOS client's handle hashing
- dir.go:10-294: cookies, verifier (:157-175), `resume3` (:95-118)
- status.go:9-106: keep the macOS EEXIST→INVAL case (:44-59)
- order.go:5-73
- appledouble.go, plus a virtual `.metadata_never_index` so Spotlight skips the mount
- server.go, without the recall code at :167-195

Drop: every v4*.go, writebehind.go, kept.go, dirchange.go, and serve_unix.go:38-96.

**SMB (about 3.5k Go lines, [INFERENCE]):**
- conn.go:404-530 and :622-648 (transport, credits, compounding), plus only the HMAC branch of :698-716
- header.go; negotiate.go fixed to 0x0210 with no negotiate contexts
- session.go:14-179; tree.go:8-81: accept IPC$ but drop the srvsvc/DCE-RPC code in ipc.go
- create.go:508-1249, rw.go, dir.go:29-183, info.go, setinfo.go, lock.go
- ioctl.go:16-188: everything except what clients need returns NOT_SUPPORTED

Drop: oplocks and leases (grant none), notify.go (NOT_SUPPORTED), CMAC, KDF, GMAC, encryption, multichannel, durable handles.

Windows glue: mount_windows.go:98-153 (WNetAddConnection4W with an SSPI identity) and :234-242 (port chosen by OS build); smbaccount_windows.go becomes a per-run account held in memory.

**Lifecycle code to keep:** mount_process_unix.go:18-76 (5 s command deadlines), mount_unix.go:106-141, mount_darwin.go:75-92 (mount table via getfsstat with MNT_NOWAIT), guard_darwin.go:9-35 (kqueue NOTE_EXIT), vnodes_darwin.go:10-25 (warning in `stoop doctor`).

**Drop:** the guard.go restart logic (it reattaches and never unmounts, :132-138), the router/registry, tune, watch, git, remote, store, fuse, winfsp and kmod.

## 5. Shared contract (S1 lands it first)
```rust
// src/overlay/mod.rs
pub struct Node(pub u64); // per run, never reused: (dev,ino) or (volume serial, FILE_ID_128)
pub trait Host: Send + Sync {
    fn root(&self, export: u32) -> Node;
    fn lookup(&self, dir: Node, name: &OsStr) -> io::Result<(Node, Attr)>;
    fn getattr(&self, n: Node) -> io::Result<Attr>;
    fn setattr(&self, n: Node, s: &SetAttr) -> io::Result<Attr>;
    fn readlink(&self, n: Node) -> io::Result<OsString>;
    fn read(&self, n: Node, off: u64, buf: &mut [u8]) -> io::Result<(usize, bool)>;
    fn write(&self, n: Node, off: u64, data: &[u8]) -> io::Result<Attr>; // synchronous, write-through
    fn create(&self, dir: Node, name: &OsStr, kind: NewKind, exclusive: bool) -> io::Result<(Node, Attr)>;
    fn remove(&self, dir: Node, name: &OsStr, rmdir: bool) -> io::Result<()>;
    fn rename(&self, fd: Node, f: &OsStr, td: Node, t: &OsStr) -> io::Result<()>;
    fn link(&self, n: Node, dir: Node, name: &OsStr) -> io::Result<Attr>;
    fn list(&self, dir: Node, attrs: bool) -> io::Result<Arc<Listing>>; // whole snapshot; protocol code pages it
    fn statfs(&self) -> io::Result<Statfs>;
}
```
**Where recording happens.** Recording lives inside the one `Host` implementation for each OS family, so the NFS and SMB servers record the same way and protocol code never records anything.

**How requests map to the `Trace`:**
- A lookup that finds the path, a getattr or access check, or an SMB create or query-info sets `touched[p].read`.
- A read also sets `.content`.
- A readlink marks the link itself.
- A listing sets `.listed` and stores `listings[dir]` from every name in the snapshot `Host::list` returns, recorded at call time even if a protocol client pages through only part of it. This is a dependency on the full directory content: it can only over-invalidate, never under-record. Protocol servers page the returned snapshot without further `Host` calls.
- An SMB listing also marks every returned entry `.read`, because Windows can answer later stats from it.
- A failed lookup inside a root is still recorded as touched, so the path is recorded as absent (`a`).
- On first access, `seen[p]` stores the server's own fstat of the path.
- On the first change to a path, the server hashes or lists the existing target first, then applies the change. That fills `priors`, `keys`, `written`, `created_dirs`, `footprint.inodes` and `file_command_writes`.
- Paths are the server's canonical host paths, so a symlink or bind-mount alias can't hide a read.
- stoop's own state directory and the server's socket directory are hidden from the view.

**Provenance.**
- The `tracer` field becomes `overlay-nfs` or `overlay-smb`, with its own `OVERLAY_VERSION`.
- Add two optional fields: `confinement` (for example `linux-ns-1`) and `contract` (2 means network and time are not tracked).
- Skip serializing them when they are empty, so ptrace and DTrace proof digests don't change. `is_current` compares them, so proofs from different observers stay unusable to each other, as today (mod.rs:90-97).
- `Proof` gains `view: Option<String>`: a hash of the observed roots, pinned identities, policy text and exposed sockets. Reuse compares it the same way `allow_network` is compared now (run.rs:4802).

**Veto: run the command but record nothing** when any of these happen:
- the host returns an error that isn't an ordinary errno;
- the recorder hits its cap;
- an input's identity at recording time differs from its first-access identity and the run didn't write it;
- confinement or teardown fails;
- unit mode is requested (it stays on ptrace in v1);
- something writes stoop's runtime-hook install.

**Not tracked by contract, and no veto:**
- network traffic, including TCP and abstract sockets;
- time and randomness;
- /proc, /sys, /dev and sysctl;
- requests to macOS system daemons over Mach/XPC;
- exposed host sockets;
- `/proc/*/environ`. Env relevance stays the heuristic README:219 already describes. A lookup of `env` or `printenv` sets `reads_full_environment`.

## 6. Confinement and what each proof can claim
**Linux ships first.**
- `sudo -n stoop __sandbox` starts a root helper. If sudo or the mount fails, stoop falls back to ptrace.
- The helper's child does the following, in order:
  1. Unshares mount, PID and IPC namespaces and makes `/` rprivate.
  2. Calls mount(2) for `nfs` at `127.0.0.1:/<secret>` with `vers=3,proto=tcp,port=P,mountport=P,mountproto=tcp,addr=127.0.0.1,nolock,nordirplus,soft,timeo=600,retrans=2` and the nosuid and nodev flags.
  3. The server serves the host's `/` and shows the pseudo-filesystem mount points as empty directories.
  4. Calls `pivot_root(".", ".")`, then detaches the old root.
  5. Mounts a fresh proc, read-only sysfs, a tmpfs `/dev` holding only null, zero, full, random, urandom and tty, a new devpts instance, tmpfs `/dev/shm`, and mqueue.
  6. Closes every inherited descriptor and drops to the caller's uid and gids.
  7. Sets NO_NEW_PRIVS (ptrace already does this, linux.rs:1060) and PDEATHSIG, then execs the command.
- **Blocks:** every host path (none exists in the namespace), `/proc/<host pid>/root`, sudo and setuid binaries, device nodes, the host's `/dev/shm` and SysV IPC.
- **Escapes:** daemons reachable over TCP or abstract sockets.
- **Claim:** every file the process tree could reach was served and recorded on first access.

**macOS ships second.**
- Observed roots are mounted over their own paths: the checkout, plus toolchain roots taken from PATH (`~/.cargo`, `~/.rustup`, `$RUNNER_TOOL_CACHE`, `/opt/homebrew`).
- The server opens each root's directory handle before mounting, then uses only `*at` calls with O_NOFOLLOW.
- `mount_nfs` connects through a 0700 Unix socket (mount_cmd.go:40-42).
- A child process calls `sandbox_init` with deny-by-default:
  - process, mach, network, sysctl and IPC operations are allowed;
  - reads are allowed only on the observed roots, metadata of their parent directories, basic `/dev` nodes, a fresh TMPDIR, and the sealed system volume (`/System`, `/usr` except `/usr/local`, `/bin`, `/sbin`, the cryptex);
  - the sealed volume is pinned as one synthetic input carrying the OS build, the same way DTrace provenance already does (macos.rs:58-64);
  - writes are allowed only to the observed roots and TMPDIR.
- **Blocks:** every other read, stat or exec, refused the same way on every run. The policy text is hashed into `view`.
- **Escapes:** Mach/XPC daemons (trustd, opendirectoryd, launchd job submission), and descriptors handed in by outside processes.
- **Claim:** every readable path was recorded, pinned to the OS build, or refused the same way every run.
- **v1 scope:** command-line toolchains only. xcodebuild and simulator jobs fall back to DTrace.

**Windows drive-letter mode.**
- The launcher maps each observed root to a drive and runs the command in the corresponding working directory. It does not rename or replace the host checkout.
- Absolute paths in arguments or the environment still name their original locations; only accesses through the mapped drive are recorded.
- **Teardown support:** the command tree runs in a job object.
- **Confinement:** no documented mechanism is known to restrict an unmodified toolchain's reads.
  - AppContainer/LPAC needs network capabilities just to reach SMB, and breaks registry, temp and pipe access.
  - Restricted tokens either still admit most of `C:\` or need ACL rewrites across it.
  - S9 measures both. Until one passes, Windows records observe-only proofs that never skip (decision D1).

## 7. Unmount and cleanup on every exit path
**Linux:** the host never sees a mount.
- **Normal exit:** the helper force-unmounts after the command exits.
- **stoop dies:** the helper sees end-of-file on a pipe from stoop and SIGKILLs the namespace's init process.
- **The helper dies:** init's PDEATHSIG fires.
- **Either way:** when the PID namespace's init dies, the kernel kills the whole tree and destroys the mount namespace with its mounts. The `soft` mount option bounds any wait on a dead server; S3's kill tests have to prove this.

**macOS:**
- **The watchdog:** before the first mount, stoop double-forks a watchdog in its own session. It holds a pipe whose write end is close-on-exec in stoop, and watches stoop's exit with kqueue.
- **If the pipe closes without a "done" byte**, the watchdog:
  1. Kills the command's process group and its recorded descendants.
  2. Force-unmounts every mount in reverse order.
  3. Confirms the mounts are gone with getfsstat (MNT_NOWAIT), retrying a bounded number of times.
- **Signals:** stoop forwards INT, TERM and HUP to the command, waits, then unmounts.
- **Panics:** the release profile aborts on panic (Cargo.toml), which also takes the watchdog path.
- **Next start:** each start first clears any stale stoop mounts, and nothing ever stats inside a mount that might be dead.

**Windows:**
- **The command tree:** kill-on-job-close kills it when stoop dies.
- **The watchdog:** it runs outside the command's job, waits on stoop's process handle, then cancels the drive mappings. If an enclosing job kills both stoop and the watchdog, the next start repairs the mappings.
- **Next start:** each start repairs anything left over.
- **Stale mappings:** a random 127.x.y.z address per run avoids error 1219 when a stale mapping survives [INFERENCE].

## 8. Slices
"Depends on" lists what must land first. S2 and S7 only need S1's signatures, so they start in parallel with S1.

**S1. Contract, Unix `Host`, recorder.** No dependencies; lands first.
- Owns: src/overlay/{mod,recorder,host_unix}.rs and the adapter that produces a `Trace`.
- Done when:
  - tests that drive `Host` on a temp tree produce the same `Input` list through `build_inputs` as `identify()` does;
  - the prior state is saved before the first write;
  - a change to a file from outside the run, after its first access, vetoes the proof.

**S2. NFSv3 server.** Depends on S1's signatures.
- Done when:
  - a conformance script (create, write, rename, symlink, link, chmod, truncate, mmap, readdir) gives the same results on the mount as on a native directory, on Ubuntu with sudo and on macOS as a user mount;
  - READDIRPLUS returns NOTSUPP;
  - no `._` files exist on disk afterwards.

**S3. Linux launcher.** Depends on S1 and S2.
- Done when:
  - a `cargo build` fixture passes on ubuntu-24.04 and ubuntu-24.04-arm;
  - these attempts all fail: reading through `/proc/1/root`, `sudo`, opening a device node, using an inherited descriptor, reading a file in the host's `/dev/shm`;
  - after SIGKILL of stoop, the helper or init mid-build, the host mountinfo has no 127.0.0.1 NFS line, no stoop-tagged processes remain, and the checkout is intact.

**S4. run.rs integration.** Depends on S1.
- Owns: trace/mod.rs, version.rs, proof.rs, run.rs, main.rs (doctor) and README.
- Covers: observer selection (`auto`, `overlay`, `ptrace`, `dtrace`), the `view` and `contract` fields, the network contract, unit-mode refusal, and the shim footprint built from server-side writes (compose.rs:230-252).
- Must apply the Unix `Host`'s hidden-name filter (its exported `hidden()` set) when validating overlay listings through `identity::matches`. `Host::list` omits those names from recorded listings, so comparing against the raw directory listing returns Changed: a safe false veto that S4 removes.
- Done when:
  - record then skip works;
  - editing a recorded input forces a run, while editing an unrecorded file still skips;
  - ptrace and overlay proofs are never used for each other.

**S5. Differential corpus.** Depends on S3 and S4.
- Runs `cargo build`, `npm ci` with tests, `pytest` and `make` under both ptrace and the overlay.
- Done when:
  - every ptrace input outside /proc, /sys and /dev also appears in the overlay's set;
  - a `make` target whose only dependency is a stat reached through `ls -l` reruns after that file's mtime changes.

**S6. macOS.** Depends on S1, S2 and S4.
- Done when, on macos-latest (arm64) and macos-15-intel:
  - the corpus passes;
  - reads of `~/.ssh` and `/usr/local` are refused;
  - after SIGKILL of stoop, no stoop mount remains after 10 s;
  - after killing both stoop and the watchdog, the next run clears the stale mount;
  - the input sets match the existing DTrace job (ci.yml:179-206).

**S7. SMB 2.1 server with NTLMv2.** Depends on S1's signatures.

**S8. Windows `Host`.** Runs in parallel with S7.
- Covers: handle-relative NtCreateFile, FILE_ID_INFO identities (for ReFS), reparse points.

**S9. Windows launcher and confinement gate.** Depends on S7 and S8.
- Runs on windows-2022 (build 20348, port 445 with LanmanServer stopped in a setup step) and windows-2025 (build 26100, any port via the transport option).
- Done when:
  - the conformance script passes on the mapped drive;
  - the command runs at the corresponding relative path on the mapped drive;
  - after a kill, the sweep removes the stale mappings;
  - Defender's cost is measured with and without an exclusion;
  - for each confinement candidate, a canary read outside the view is blocked while `cargo` and `node` hello-world builds still pass.

**Independent review** is required for S3, S6, S9 (security boundaries) and for S7's authentication and signing. The other slices get a review bounded to their named risks.

## 9. Risks, highest first
1. Windows confinement may have no workable mechanism.
2. macOS:
   - deny-by-default can break real toolchains;
   - mounts are machine-wide, so accesses by other processes get recorded too, which hurts the skip rate;
   - sandbox-exec has reported failures on macOS 26 [INFERENCE];
   - mounting over root-owned roots needs sudo.
3. Listing caches: closed by NOTSUPP and per-entry SMB recording, but only once S5's mutation test passes.
4. Loopback NFS can deadlock under memory pressure: the unprivileged server can't set PR_SET_IO_FLUSHER, which needs CAP_SYS_RESOURCE. Fallback: run the server in a helper-forked process that sets the flag, then drops its uid.
5. Performance:
   - one GETATTR per open (close-to-open consistency);
   - installs that create many small files;
   - macOS's kern.maxvnodes cap;
   - Defender scanning SMB reads (ovnfs measured 4.8 s, falling to 3.7 s with an exclusion).
6. A raw mount(2) of NFS without `mount.nfs` may not work on runner kernels. Unproven until S3.
7. Host sockets can't be reached through NFS, so ssh-agent and docker steps break (D2).
8. Every existing proof goes cold when the observer switches. The network promises in README:49 and :231 change.

## 10. Decisions for Jason
**D1. If no Windows mechanism passes S9:**
- (a) Windows stays observe-only and never skips until one passes. **Recommended.**
- (b) Windows skips under a named, weaker claim.
- (c) Use ETW to detect reads outside the view and veto. ETW is a tracer, and whether it reports fast-path attribute queries is unproven.

**D2. Host daemon sockets (`SSH_AUTH_SOCK`, `docker.sock`):**
- (a) Unreachable by default. A `--socket PATH` flag exposes one, recorded in `view` and documented as untracked. **Recommended.**
- (b) Always exposed.
- (c) Any use vetoes the proof.

## 11. What would prove this spec wrong
- S5 finds a ptrace input the overlay misses outside the pseudo-filesystems.
- Runner kernels refuse the raw NFS mount.
- macOS refuses a non-root mount over the checkout, or Seatbelt can't express the allow-list without breaking `cargo` or `node`.
- Windows clients refuse dialect 2.1.
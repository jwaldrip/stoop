This is the historical plan, including its pre-flip descriptions and gates. The Z1 and Z2 changes remove the development observer switch, the old observers, and the runtime hooks.

This spec was written by a planner on the configured plan model, without editing, mounting, pushing or calling a GitHub write API. The delivery owner amended it on 2026-12-09 after the maintainer answered its questions. The amendments are applied in place below; this section records them.

**The maintainer's answers** (ask of 2026-12-09, result `{"q1":"none","q2":"together"}`; the full record is §6).
- Q1, no speed gate. "No speed gate: flip on correctness, publish the numbers." No performance number blocks the flip. The matrix still measures, and slice X publishes what it measured. Every correctness check still gates.
- Q2, flip and delete together. "As originally planned: flip and delete in the same release. Rolling back means pinning the previous release." There is no rollback lever, no release between the flip and the deletion, and no wait on consumer pipelines before the deletion.

**What the answers changed in this spec.**
- The order is X, then Z1, then Z2, then one release (§4). release.yml on main runs on a push to main that changes Cargo.toml and builds when tag `v<version>` does not exist yet, so the version bump is the last change, after Z2, and no version bump reaches main between X and Z2.
- `STOOP_OBSERVER` and the `ptrace` and `dtrace` values of `--observer` are development switches on main. The dominance job and the tracer tests need them until Z1. They are not documented, they are not a way back, and Z1 removes them without a notice (§1(a), §2, §3).
- The gate is correctness only. `thresholds.json` is gone and `report.py` renders the numbers for publication (§4 M1, §5).
- Z1 no longer waits for a release or for consumer pipelines (§3). The dominance comparison against ptrace is still required before Z1, because Z1 deletes the only oracle.

**Two changes that do not come from the answers.**
- The Linux tier order is the delivery owner's design: `fuse-userns`, `fuse-sudo`, `nfs-sudo`, `fuse-host` (§1(h)). The maintainer was told in the same form and was not asked. The maintainer's D2 answer covered hosts without passwordless sudo; a hosted runner has sudo and gets a mount private to the run.
- PR #292 now carries the launcher and the tiers, so slice L is split into L1 (#292) and L2 (§4).

**Read this first: new evidence changes two of the brief's assumptions.**
- Tier 1 (rootless FUSE) cannot run on GitHub-hosted Linux. Both ubuntu-24.04 images (x86 and arm) set `apparmor_restrict_unprivileged_userns=1`, so `unshare --user` fails with `write failed /proc/self/uid_map: Operation not permitted` (run 48396387195, jobs 148633817228 and 148633817595). Hosted runners have passwordless sudo, so they use `fuse-sudo` (§1(h)).
- PR #292 held the FUSE protocol server and no launcher when this spec was written. Its description then said "Mounting and launcher integration are the next steps" and "The FUSE protocol has not yet been exercised through a real mount", and its probe workflow failed on both hosted runners. The delivery owner has since steered that worker to build the launcher and the four tiers in the same PR. That work is slice L1 (§4).

---

# S3: the overlay becomes the only observer

The base is main at 9a658753, the merge of #295. Its tree is the tree of 5584ea8f, and all `file:line` references are to that tree. Line numbers drift as slices merge, so find code by symbol name.

## 0. Other findings that shape the design

- Read-then-rewrite gap. ptrace turns a written file's prior state into an input when the write followed a confirmed read (`bound_priors` and `atomic_landings`, run.rs:7109-7124 and 7171-7178). The overlay fills neither field. A command that reads `n` and writes `n+1` never skips under ptrace but would skip under the overlay. The probe's `target/.rustc_info.json` case passed only because its bytes did not change, and the probe corpus has no case that would expose this.
- Blob ids only affect speed. A null `oid` makes the planner record `oid-unavailable` and read the blob instead (eval.rs:212-220, 302-305). Blob ids do enter proof digests.
- `src/hook` is placeholder parsing (hook/mod.rs:1), not runtime hooks. Only `hook/registry.rs`, an exec-event diagnostic fed by ptrace's `execs` (run.rs:5907), goes away with the tracers.
- `SocketRootSnapshot` is tracer-only. ptrace is the only producer of `socket_absences` (linux.rs:4169), so it is deleted, not kept.
- `--observer` was never released (it is absent from v0.7.0). `--allow-network` has been released since v0.6.0.
- No Windows binary is ever built. Neither release.yml (lines 64-70) nor action/src/lib/release.js (lines 1-4) has a Windows target. Until the release owner adds one, Action users on Windows get the fallback wrapper and the flip does nothing for them there.
- Explicit `--observer overlay` on an old Windows build exits 2 without running the command (run.rs:2885-2897). That contradicts the "run without a proof" rule.
- One macOS test mounts on a developer Mac. `mount_conformance` (nfs/tests.rs:314) is ungated, so `cargo test` on macOS mounts NFS. Until slice T gates it, workers on the Mac run `cargo test -- --skip mount_conformance`.
- The probe numbers came from debug builds. Every gate measurement must use release builds.

## 1. Preconditions: decided designs

### (a) View hash per D3(a). Slice A.

**Exact bytes.**
- `view = hex(blake3("stoop-overlay-view-3\0" ++ field("checkout") ++ field(root_k) for each further root in sorted order ++ field(policy)))`.
- `field(x) = u64_le(len(x)) ++ x`.
- `root_k` is `canonical(path).as_encoded_bytes()`.
- Root 0, the checkout, is hashed by its role rather than its path. Every input inside the checkout is already stored as a checkout-relative key, so the checkout's absolute location does not need to be in the hash.
- `policy` is a set of lines, sorted, deduplicated and joined with `\n`:
  - `hide <i> <rel>` for each hidden path that lies inside root `i`. `rel` uses `/` separators. The store is the only hidden path in the view; the per-run socket directory is not.
  - On Windows, a line holding the existing `PATH_MODE.policy_text()` bytes.
- Removed from the hash: Unix device and inode numbers, Windows volume serial and file id, and the absolute path of the hidden store. `overlay_view` stops building a `WindowsHost`.

**Root set** (current rules, plus the macOS rule from (g)):
- Root 0: the canonical checkout.
- Further roots: `$HOME/.cargo`, `$HOME/.npm`, `$HOME/.rustup` (when a PATH entry has a `.cargo` component) and `$RUNNER_TOOL_CACHE`. Each is included only when a PATH entry starts with it. Overlapping roots are dropped as today. The shim home is a further root until slice Z2.

**How reuse then works.**
- Fresh runner on the same image: same paths, so same view.
- Checkout re-cloned at the same path: same view.
- Checkout moved or copied: same view, as long as the tool roots match. A store inside the checkout is still `hide 0 .stoop`; a store outside every root is not in the view.
- Different PATH, HOME, RUNNER_TOOL_CACHE, or macOS CI versus non-CI: the view changes and the run reports `view changed`.

**What replaces device and inode ids.** Nothing in the view. A swapped root is reused only if every entry recorded under it still verifies: content ids, `dl:` listings, kind ids and absences. That is exactly the proof's claim. A symlinked root is hashed by its canonical target, so retargeting the link changes the view.

**Format and version.** `Proof.view` stays a 64-hex `Option<String>`. The new domain string makes every overlay proof recorded before slice A miss with `view changed`. `PROOF_VERSION` stays 9.

**Diagnostics.** `observer_matches` returns `Match`, `ProvenanceChanged` or `ViewChanged`. The diff at run.rs:5005-5008 becomes `("provenance","changed")` or `("view","changed")`, so users see `stoop: run <key>: view changed`. The view is computed once per lookup, not once per proof.

**Provenance.**
- Tracer names: `overlay-nfs` (macOS, and Linux `nfs-sudo`), `overlay-fuse` (the three Linux FUSE tiers, set in slice L2), `overlay-smb` (Windows).
- New field `Trace.overlay_frontend: Option<&'static str>`; `None` means the platform's default name.
- `Provenance::is_overlay_match()` checks that os and arch equal the running binary's, the tracer starts with `overlay-`, version equals `OVERLAY_VERSION`, and contract is `Some(2)`.
- NFS and FUSE proofs are interchangeable because both record through the same `Host` (overlay/mod.rs:5-8) and both must pass (e).

**Observer switch (development only).** Selection order is `--observer`, then the `STOOP_OBSERVER` environment variable (`auto|overlay|ptrace|dtrace`), then `auto`. It is resolved once at the top of `run_core`. An invalid value prints `stoop: ignoring STOOP_OBSERVER=<v>: expected auto, overlay, ptrace, or dtrace`. The flag already accepts those four values on main (main.rs:1207-1212); slice A adds the variable, so slice T can run the whole test suite under the overlay. Neither the variable nor the `ptrace` and `dtrace` values are a way back for users: they are not documented, and Z1 removes the variable and both values (§3).

### (b) Planner accepts overlay proofs. Slice B.

- `proof_platform` (eval.rs:433-443) accepts a tracer starting with `overlay-` only when `contract == Some(2)` and `version >= MIN_PLANNABLE_OVERLAY_VERSION`.
- The new constant in version.rs is set to 2. Slice X sets `OVERLAY_VERSION = 2`, so no overlay proof can be planned before the flip.
- Planning stays Linux x86_64/aarch64 only.
- Messages: below the floor, `recorder too old: re-record`; any other mismatch, `proof uses an unsupported platform or tracer`.
- The "proved" detail for overlay proofs (eval.rs:1241) reads `repository inputs match; outside inputs, environment, network and time are assumed`. The planner cannot recompute the planned runner's view, so the view is assumed, in the same way absolute inputs outside the payload already are (eval.rs:892-905).
- Fields that only ptrace or shims fill are inert for overlay proofs: socket ids (eval.rs:860-871) and the hook floors. `allow_network` must be present (eval.rs:738-740); overlay proofs always carry it.

### (c) Blob ids. Slice C.

Input oids are produced; prior oids are not, and the planner hashes those blobs as it does today.
- On Linux, `launch_overlay` calls `oid_attrs::capture(real_root)` before building the host and stores the result in `trace.oid_epoch`. Planning is Linux-only, so this is the only platform that captures.
- New pure function `oid_attrs::writes_invalidate(&Epoch, written_paths) -> bool` mirrors linux.rs:2323-2361:
  - Paths inside the checkout invalidate on any of: a name in the epoch's watch set, a `.gitattributes` basename, a `.git` path component, the git dir or common dir, a regular file whose current link count is above 1, or a watched inode.
  - Paths outside the checkout invalidate only on a watched name or a watched inode.
- `trace.oid_attrs_changed |= writes_invalidate(...)` runs over `trace.written` and `created_dirs`.
- linux.rs is not edited; this duplication lasts until Z1.
- An attribute change outside the roots is not recorded, but it cannot cause a false skip. The shortcut requires the recorded raw-byte blob id to equal the tree blob, and the planner checks conversion again at the planned revision (eval.rs:204-210).

### (d) GitHub Actions file commands. Slice C, in new file `src/gha/file_commands.rs`.

**Rule.** A run that changes the contents of any file named by `GITHUB_OUTPUT`, `GITHUB_ENV`, `GITHUB_PATH`, `GITHUB_STATE` or `GITHUB_STEP_SUMMARY` is not recorded.

**Mechanism.**
- Before the launch, `Snapshot::capture()` records each set variable's file as absent, or as length plus blake3 hash. A file larger than 16 MiB, or one that cannot be read, is recorded as unverifiable.
- After teardown, `changed()` compares again. A difference pushes `it wrote a GitHub Actions file command` into `trace.unsound`, which is the tracers' exact string. An unverifiable file pushes `cannot verify GitHub Actions file command <NAME>: <why>`.
- Enforced in both `launch_overlay` variants on all three OSes.

**Why this is sound.** The runner reads only the final bytes of these files. A recorded run left them byte-identical, and a skip also leaves them unchanged, so the runner sees the same outputs either way. stoop's own writes to these files happen only in `stoop plan` and `stoop summary`, never inside `stoop run`.

### (e) Soundness: overlay records dominate tracer records. Slices R, M1, M2.

**The property, as checked.**
- Let T be the ptrace proof and O the overlay proof, both recorded with the same command on byte-identical fixture trees.
- Only T's inputs under O's roots count, excluding `/proc`, `/sys` and `/dev`.
- For every `(p, x)` in T's inputs, at least one rule must hold:
  - D1: O's inputs contain `(p, y)` where `y`'s class is at least `x`'s. Class order: `a`; kind (`d`, `fk`, `xk`); `dl:` covers `d`; content and link (`f:`, `x:`, `l:`). When the classes are equal the ids must be equal. When `y`'s class is higher it must agree with `x`'s kind (`f:` with `fk`, `x:` with `xk`, `dl:` with `d`). A pair that disagrees is its own violation kind, `differs`: the two observers saw different states, or the trees were not identical.
  - D2: `x = a`, and O's inputs contain `(q, a)` where `q` is a proper path-component prefix of `p` under the same root.
  - D3: `O.priors[p] == x`, and either `O.outputs[p] == x` or `O.inputs[p] == x`.
- Records that appear only in O are allowed.

**Recorder change for parity.** In `Recorder::change`, the first change to an in-scope path whose `touched` entry has `content == true` inserts its key into `trace.bound_priors`. `build_outputs` already promotes a bound prior to an input when the output differs (run.rs:7171-7178). A fault-injection switch `STOOP_TEST_NO_BOUND_PRIORS` disables this for negative controls.

**Proof in CI.**
- While the tracers exist: M1's dominance job on Linux compares ptrace against each available tier.
- Permanently: M2's semantics suite on all three OSes.

### (f) Environment heuristic. Slice R.

`reads_full_environment` is set only when the touched basename is `env` or `printenv` and its parent is one of the canonical PATH directories. On Windows, `.exe` variants also match, case-insensitively. PATH is captured by `Recorder::new` through a test seam `Recorder::with_path_dirs`. Command-text and input-script dump detection (env_relevance.rs:545-590) is unchanged.

### (g) macOS roots. Slice A.

On macOS, further roots are added only when `CI` is `true` or `1`, case-insensitively; otherwise the view is the checkout only. Linux and Windows are unchanged. The shim home keeps today's behaviour until Z2.

### (h) Linux launcher. Slices L1 (#292) and L2.

**Tier order.** `const ORDER = [fuse-userns, fuse-sudo, nfs-sudo, fuse-host]`. D2(c), "build a rootless FUSE frontend first", decided what a host without passwordless sudo or mount rights gets: it tries `fuse-userns` and then `fuse-host`, both rootless. A host with passwordless sudo, which includes every GitHub-hosted runner, gets a mount private to the run and never the host-wide one. If the release-build numbers show FUSE slower than NFS, `nfs-sudo` moves ahead of `fuse-sudo`.
- `STOOP_OVERLAY_TIERS` (a comma-separated list) restricts and orders the tiers for tests and CI. It sits outside the view.
- A tier counts as started only when every root is mounted. Otherwise it is torn down, its reason recorded, and the next tier tried.
- An error after the child has started never triggers a retry.
- The root set is computed before any tier is chosen and never changes between tiers.

**Tier 1, `fuse-userns`** (rootless, private to the run).
- Unshare user, mount and PID namespaces with an identity uid/gid map, mount `fuse` with `fd=N,rootmode=40000,user_id,group_id` and `nosuid,nodev`, then exec the command as the caller.
- Teardown: the PID namespace's init dies, as with `nfs-sudo` today.
- GitHub-hosted ubuntu-24.04 blocks it (AppArmor, see the top of this document), so CI proves it only in a job that lifts that restriction.

**Tier 2, `fuse-sudo`** (needs `sudo -n`, private to the run). This is the tier a GitHub-hosted runner uses.
- The existing sudo launcher's private mount and PID namespaces, with FUSE mounted inside them by root: `fd=N,rootmode=40000,user_id,group_id,allow_other,default_permissions`.
- The descriptor goes back to the unprivileged server over a socket pair with `SCM_RIGHTS`. The command runs as the caller's uid.
- Teardown: the namespace's init dies, exactly as `nfs-sudo` does today.

**Tier 3, `nfs-sudo`.** The existing launcher, unchanged.

**Tier 4, `fuse-host`** (rootless, host-wide, the last resort for a host with neither user namespaces nor passwordless sudo).
- `fusermount3` with `_FUSE_COMMFD`; the descriptor comes back over `SCM_RIGHTS`; options `fsname=stoop,subtype=stoop,default_permissions`.
- A new hidden `__fuse_guard` helper follows the macOS guard protocol (launch_unix.rs:404-640): it is the command's parent, runs in its own session and is set as `PR_SET_CHILD_SUBREAPER`. If stoop exits without sending `done`, the guard kills the tree and runs `fusermount3 -u -z` on each root in reverse order, confirming through `/proc/self/mountinfo`.
- On a normal finish, leftover descendants are killed before the unmount, so nothing reads through the mount after the trace is closed.
- Only the server process holds `/dev/fuse` descriptors.
- Each root gets a non-blocking `flock`; if any lock is held, the tier is skipped.
- At startup on Linux, stale `fuse.stoop` mounts whose guard is dead are repaired, as macOS does at main.rs:285.

**All tiers.**
- The command starts with its working directory resolved through the mount.
- Between mount and teardown, stoop touches no path under a root except through `Host`.
- A `Host`, and the `Recorder` inside it, is constructed before any of its roots is mounted. `Recorder::new` canonicalizes the PATH directories by path, and after the mount a path under a root resolves through stoop's own server. For the same reason `Recorder::touch` never reads the filesystem.
- A FUSE shutdown that returns `WouldBlock` vetoes the proof.

**What #292 (slice L1) must contain when it merges.**
1. `FuseServer: Server` taking `Bind::Fuse { devices }`, one descriptor per export in `LaunchSpec.roots` order, under `cfg(target_os = "linux")`.
2. `Host::fsync` and `Host::rename_flags`, implemented by `UnixHost`.
3. A documented `WouldBlock` result from shutdown when a request is blocked.
4. Recording stays only in `Host`, and listings stay names-only (commit a5bee6dd).
5. `overlay-fuse.yml` must either report its probe result without failing or be removed, so it does not merge as a red check.
6. The launcher for the four tiers, `STOOP_OVERLAY_TIERS`, and the per-tier proof in overlay-fuse.yml, as listed under L1 in §4.

## 2. The flip (slice X)

**What `auto` means after the flip.**
- Linux and macOS: the overlay.
- Windows: the overlay on build 26100 or later.
- `--observer overlay` behaves identically to `auto`.
- Until Z1 merges, `STOOP_OBSERVER=ptrace|dtrace` and `--observer ptrace|dtrace` still select the old observers on main. The dominance job and the tracer tests use that. It gives no way back (Q2): no release is cut between X and Z2, and Z1 removes it.

**What users see when the overlay cannot start.**
- Before the child starts: `stoop: not traced (overlay could not start: <reasons>); running without a proof`, then the command runs and its exit code is returned.
  - Linux reasons are listed per tier: `fuse-userns: …; fuse-sudo: …; nfs-sudo: …; fuse-host: …`.
  - Windows: `unsupported Windows build N; the overlay needs build 26100 or later`. The exit-2 branch at run.rs:2885-2897 is removed.
  - macOS keeps its existing stand-down reason.
- After the child starts: the existing `stoop: not recorded: <reason>`.
- The `not traced` prefix and the MCP `traced` field keep their names, for parser and schema stability. S4 can rename them.

**Other changes in X.**
- `trace::UNAVAILABLE` becomes `the overlay observer needs Linux, macOS, or Windows build 26100 or later`.
- These callers switch from `trace::supported()` to the new `overlay::available()`: main.rs:1408 (job journal gate), metrics/mod.rs:111, metrics/stats.rs:183, mcp/tools.rs:522.
- `--allow-network`: accepted with no effect. Overlay proofs record `allow_network: Some(true)`; reuse at run.rs:5043 and 5085 skips the comparison for proofs that carry `view`; the help text says the overlay never tracks the network.
- Tracer-only switches:
  - `STOOP_MACOS_TRACE`: one notice that it is ignored. The notice names no other switch.
  - The `STOOP_DTRACE_*` variables are read only when a test selects DTrace, until Z1 deletes their readers. After Z1 they are ignored without a notice.
  - The `STOOP_SHIM*` variables and runtime-hook evidence are unchanged until Z2.
- `stoop doctor`:
  - Runs the overlay self-test on a scratch temp root, using `cat probe` or `type probe`, and checks that the trace recorded `probe` with content.
  - Linux: one line per tier, each tested by forcing that tier.
  - macOS: says whether tool roots apply (CI or not) and, when `mount_nfs` is refused, gives the Network Volumes privacy permission hint.
  - Windows: reports the build number.
  - Exits 0 when any tier or the self-test passes. From X on, doctor prints nothing about ptrace or DTrace. The shim lines remain until Z2.
- Versions: `OVERLAY_VERSION = 2`. Every overlay proof from before X goes cold. ptrace and DTrace proofs report `provenance changed`, a one-time cold start. Old files load and are pruned by age.
- X commits a golden fixture `tests/fixtures/overlay/golden-proof.json` and asserts its `digest()` and `signature()`.
- Action: nothing required for Linux and macOS. It needs a Windows target once the release owner builds one. In Z1, its `dtrace` input becomes a no-op notice. The Action's fallback wrapper and `tests/action_shim.rs` are unaffected because `--observer` stays a value-taking option.
- Docs: only sentences made false by the flip. The documentation survey's ranges: README.md:22, 46-57, 142-146, 152-164, 191-199, 209-227, 233-239; site/pages/index.html:326-331; docs/blind-spots.html:2-23, 110-128; how-it-works.html:2-13, 37, 86-91; cli.html (doctor, `--observer`, `--allow-network`, DTrace env); ci.html:12-15, 23, 49-50, 244-248; faq.html:8-9, 18-19; getting-started.html:10-11, 46-52; mcp.html:42-43; roadmap.html:30, 37; plus the main.rs usage text.
  - Amendment, 2026-12-10 (owner: "lets make sure all of our docs are updated with the fuse version to reflect all of this"). The documentation is no longer limited to sentences the flip makes false, and X does not edit it. Two documentation slices own it: the design-record slice (branch `docs/s3-overlay-design`: docs/overlay-observer.md as the current design record, docs/overlay-flip-plan.md, AGENTS.md, collector/OPERATIONS.md; lands with wave 3) and the release-docs slice (branch `docs/s3-overlay-release`: README.md, everything under site/, action description text; describes the release state; lands with the flip, through the same integration merge as Z1 and Z2). The documentation fact sheet is kept outside this repository. X still generates `docs/overlay-measurements.md` from the gate run and still owns the usage text and MCP descriptions; the release-docs slice sends X the wording list and adds the links in a last pass against the flip's tree.
  - The pages describe the state the release ships in: the overlay is the only observer. No page describes a way to select ptrace or DTrace.
  - X adds an upgrade note to the README and ci.html. It says that this release removes ptrace and DTrace tracing, that every proof is recorded again once, that a step which depends on the network is now recorded and can be skipped unless a probe names what it depends on, and that going back means pinning the previous release of the binary and the Action.
  - X adds `docs/overlay-measurements.md`, rendered by `scripts/matrix/report.py` from the gate run at the X head, and links it from the README and how-it-works.html. That is where the numbers are published (Q1).
- Before X merges, the delivery owner tells the release owner four things: X changes the default; Z1 and Z2 follow on main and delete the tracers and the shims; the one release that contains all three records every proof again; and no version bump may reach main between X's merge and Z2's merge.

## 3. Deletion: two PRs, Z1 then Z2

The deletion is two PRs, and both ship in the same release as X (Q2). Z1 removes the tracers and the development switch and is the irreversible step. Z2 removes an opt-in subsystem whose code threads through environment relevance and proof fields. Z2 goes second because the tracers host the shim hooks (`run_with_shim`, `ShimActivity`), which Z1 removes. Every commit in each PR must compile on Linux, macOS and Windows; the commit orders below guarantee that.

**Amendment, 2026-12-10 (delivery owner, from slice T's manifest).** 35 tests labelled Z2 (the shim tests) select ptrace or DTrace, and the tracers host the shim hooks, so after Z1 those tests have nothing to run against. Settled:
- Z1 and Z2 stay two pull requests and land on main through one integration merge, so main never holds the state between them. The gate condition below is unchanged: it is proven on the tree Z1 merges onto, which contains X.
- In Z1, the commit that removes the `ptrace` and `dtrace` values marks every Z2-labelled test that selects a tracer as ignored with the reason `removed in Z2`. Z2 deletes them. Z1 deletes nothing labelled Z2.
- `tests/tracer_only.txt` marks those tests with a third field: `path::fn  Z2  tracer`.

**Must be proven before Z1 merges:**
1. M1's correctness gate, dominance job included, is green on a tree identical to main's tree at the commit Z1 merges onto. That tree contains X. The run's artifacts are archived as `overlay-dominance-final`, and Z1's pull request links the run.
2. M2's suite is green on all three OSes on main.
3. Z1's pull request names the last commit on main that still has the tracers.

Z1 does not wait for a release or for consumer pipelines (Q2). The dominance comparison cannot be repeated after Z1, because Z1 deletes ptrace, the only oracle.

**Z1 commits:**
1. Remove the development switch: delete `STOOP_OBSERVER` and the `ptrace` and `dtrace` values of `--observer`, so every observed run goes to the overlay. `--observer` keeps `auto` and `overlay`, and any other value is the ordinary usage error. There is no removal notice: the variable and the two values exist only on main, in no release.
2. Delete the consumers of fields only the tracers fill: socket assembly (run.rs:7053-7108), `landing_verified`, `atomic_landings`, `magic_links`, `consumed`, the `execs` diagnostic (run.rs:5907), DTrace diagnostic dispatch (run.rs:2076-2114, 3383-3392), `tracer_armed`, `observe_runners`/`observe_reads`, and the `lookup_until` `record` parameter (constant `false` at run.rs:3566).
3. Delete `src/trace/linux.rs`, `src/trace/linux/`, `src/trace/macos.rs`, `src/trace/macos/` and `src/hook/registry.rs`.
   - In trace/mod.rs: `Scope` (including `unit_floor`), `supported`, `current_tracer`, `TRACER`, `Provenance::{dtrace,is_current}`, `ExecEvent`, `AtomicLanding`, `SocketRootSnapshot`, and the fields `consumed`, `atomic_landings`, `magic_links`, `socket_*`, `execs`, `prior_oids`, `prior_oid_bases`, `unit_refusals`, `dotdot_misses`, `link_misses`.
   - In version.rs: `TRACER_VERSION` and `MIN_PLANNABLE_RECORDER_VERSION`.
   - The ptrace branch of the planner, and the `SOCKET_*` ids in input.rs, proof.rs and eval.rs. An unknown id must verify as changed, with a test.
4. Delete tests and CI: `tests/tracer_errors.rs`, `tests/macos_diagnostic.rs`, `tests/macos_record.rs`, `tests/normalize_recorder_fixtures*.py`, every Z1 entry in `tests/tracer_only.txt`, the ci.yml `macos-dtrace` job, the linux job's x32/userfaultfd and traced-budget steps, and overlay-matrix.yml's ptrace and DTrace modes and dominance job, with `dominance.py` and its tests (the archived `overlay-dominance-final` run is the record). Correct every doc that still mentions ptrace or DTrace, and make the Action's `dtrace` input a no-op that prints one notice.

**Z1 keeps:** `Trace` with `touched`, `seen`, `listings`, `overlay_*`, `footprint`, `bound_priors`, `written`, `created_dirs`, `keys`, `priors`, `oid_epoch`, `oid_attrs_changed`, `file_command_writes`, `unsound`, `unplannable`, `status` and the shim fields; `Touch`; `ExitKind`; overlay-only `Provenance`; the `identity` module; `OVERLAY_VERSION`, `PROOF_VERSION` and the plannable floor; `hook/{mod,config,store}.rs`; the `__sandbox`, `__overlay_guard`, `__overlay_windows_guard` and `__fuse_guard` helpers; the fault-injection feature; `libc`.

**Z2 commits:**
1. Remove shim integration from run.rs, main.rs and the view. `STOOP_SHIMS`, if set, prints one removal notice.
2. Delete `src/shim/**`, `shims/**`, the trace shim fields and `ShimActivity`, the runtime-hook evidence joins in environment relevance and write targets, and `stoop prune --shims`, which then exits 2 with a removal message.
3. Delete `tests/shim_*.rs`, `tests/common/shim.rs`, `tests/fixtures/shim/**`, the Z2 manifest entries, and the workflows `shim-core.yml`, `shim-node.yml` and `shim-python.yml`. Correct the runtime-hook docs.

**Z1 and Z2 acceptance:**
- The golden digest and signature are unchanged. X, Z1 and Z2 ship in one release, so users see one cold start either way, but a digest that moves during a deletion means the deletion changed what an overlay proof says.
- An old ptrace proof in the store produces `provenance changed`, not a crash, and is re-recorded.
- `git grep -nIE 'ptrace|seccomp|dtrace|STOOP_MACOS_TRACE' -- src tests` after Z1 matches only the `STOOP_MACOS_TRACE` notice, the old-proof fixture above, and their tests.
- The equivalent grep for `shim|STOOP_SHIM` after Z2 matches only `tests/action_shim.rs`, `action/**` and the notice.

## 4. Slices

All prefixed S3-. "Owns" means no other slice edits those files at the same time. Merge commits only.

**Order.**
- Wave 1, in parallel: A, B, R, M1. L1 (#292) is already in flight; it waits for nothing in this list and merges when it is green.
- Then C, after A.
- Then T and M2 in parallel, each after C and R.
- Then L2, after L1, A, T and M2.
- Gate: dispatch M1 at L2's merge commit, and fix what its correctness checks find.
- Then X. M1's correctness gate is green at the X head.
- Then Z1, then Z2. Both may be prepared on top of X's branch before X merges, so the three merge close together.
- Then one release. The version bump in Cargo.toml is the last change, after Z2. No version bump reaches main between X's merge and Z2's merge.

**Shared-file sequence:**
- run.rs: L1 and A (different functions: L1 the Linux branch of `launch_overlay`, A the `run_core` head and the view code) → C → T → L2 → X → Z1 → Z2. C edits `launch_overlay` after L1 has merged, or merges main in when L1 lands first.
- overlay-cli-proof.sh: A → C → L2
- overlay-cli.yml: M2 → L2
- overlay-matrix.yml: M1 → Z1
- ci.yml: T → X → Z1
- main.rs: L1 → X → Z1 → Z2
- version.rs: B → X → Z1

**macOS cost.** Push macOS-affecting commits in one batch per review round, after Linux and unit checks are green.

**Testing constraint.** Agents never mount locally on the Mac. Linux overlay tests run in CI.

### A. View identity, macOS roots, observer knob
- Owns: run.rs (`run_core` head, `overlay_requested`, `observer_matches`, view code, diff at 5005-5008), trace/mod.rs (`Provenance`, `Trace.overlay_frontend`), the proof.rs:1778 test, scripts/overlay-cli-proof.sh.
- Contract: §1(a) and §1(g); pure function `compute_view(&ViewInput)`.
- Acceptance: `cargo test --locked overlay_view` passes on Linux, macOS and Windows CI.
  - Same tool roots with the checkout at `/a/x` versus `/b/y`: equal hashes.
  - Re-created checkout directory: equal.
  - Tool-root path differs: different.
  - Store inside versus outside the checkout: different. Two stores both outside every root: equal.
  - macOS without CI: roots are the checkout only.
  - The equal/different pairs are the negative controls.
  - overlay-cli-proof.sh: `cp -a` the checkout to a new path and get `skip ci`. Prepend a different `RUNNER_TOOL_CACHE` path to PATH and get `view changed`.
- Parallel: yes.

### B. Planner
- Owns: plan/eval.rs, plan/recorded_tests.rs, trace/version.rs.
- Contract: §1(b).
- Acceptance: `cargo test --locked plan::` on Linux.
  - Overlay proof at v2 with contract 2: `proved`, with the overlay detail text.
  - v1: `recorder too old: re-record`.
  - Contract `None`: unsupported.
  - macOS overlay proof: unsupported.
  - ptrace v15: unchanged.
  - Each refusal is paired with an accepted case as its control.
- Parallel: yes.

### R. Recorder parity
- Owns: overlay/recorder.rs and new overlay/recorder_tests.rs, which drives `UnixHost` or `WindowsHost` on a temp tree with no mount, declared via `#[path]` from recorder.rs.
- Contract: §1(e) bound rule and §1(f).
- Acceptance: `cargo test --locked overlay::recorder` on all three OSes.
  - Read then write: the key is in `bound_priors`, and `assemble` puts the prior into `inputs` when the output differs.
  - Write without a read: not bound (the control).
  - A directory `env/` under the checkout does not set `reads_full_environment`; `<PATH dir>/env` does (the pair is the control).
- Parallel: yes.

### M1. Matrix, dominance checker, gate
- Owns: new `.github/workflows/overlay-matrix.yml` (`workflow_dispatch` only, inputs `repeats` defaulting to 5, `linux_extra_a`, `linux_extra_b`), and `scripts/matrix/**` ported from `origin/probe/overlay-vs-ptrace:scripts/probe/*`, plus `dominance.py`, `test_dominance.py`, `gate.py` and `report.py`.
- Contract: §1(e) rules; §5 measurements. There are no thresholds: the gate is correctness only (Q1).
- Observer selection: every recorded run passes `--observer ptrace` or `--observer overlay` explicitly (both exist on main), and for the overlay also `STOOP_OVERLAY_TIERS=<tier>` once L1 has merged. The driver then reads the proof and fails the run unless its `tracer` is the one that was asked for. A dominance comparison between two records from the same observer proves nothing.
- Acceptance: `python3 -m unittest scripts/matrix/test_dominance.py` passes.
  - Positive fixtures for D1, D2 and D3 pass.
  - Removing the absent ancestor, weakening content to kind, and an output that differs from the prior with no input each produce exactly one violation naming the path.
  - A dispatched run uploads `results.json` for every runner. The gate may fail at this stage.
  - `gate.py` exits 1 on a results file with one injected dominance violation, and exits 0 on a results file whose only bad values are slow timings. The second case is the control that speed never gates.
  - `report.py` renders one Markdown table per runner from `results.json`, with native, ptrace and each overlay tier side by side.
- Parallel: yes.

### C. Launch evidence
- Owns: run.rs `launch_overlay` (both variants), new `src/gha/file_commands.rs` (registered in gha/mod.rs), oid_attrs.rs, the overlay-cli-proof.sh cases.
- Contract: §1(c) and §1(d).
- Acceptance: 
  - Unit tests: unchanged file → none; one appended byte → WROTE; absent then created → WROTE; over 16 MiB → unverifiable; `writes_invalidate` cases from linux.rs, with an unrelated path returning false as the control.
  - Linux CI: a dynamically built `$GITHUB_OUTPUT` name prints `not recorded: it wrote a GitHub Actions file command` and the second run executes.
  - A tracked input's `oid` equals `sha1:` plus `git rev-parse HEAD:<f>`. A run that writes `.gitattributes` yields `oid: null`.
  - Control: a write to an unrelated file in `$RUNNER_TEMP` is still recorded and skipped.
- Depends: A.

### M2. Permanent semantics suite
- Owns: new `scripts/overlay-semantics.sh` and `tests/overlay_semantics.ps1`, plus steps in overlay-cli.yml, overlay-macos.yml and overlay-windows.yml.
- Cases: 
  - S1 absent ancestor: creating `a/b/c` reruns; creating `z/b/c` still skips.
  - S2 read-rewrite with the same bytes: skips, and an edit reruns.
  - S3 counter: never skips.
  - S4 a `make` target reached only through `ls -l`: an mtime change reruns.
  - S5 listing: adding a file reruns; an unread content edit still skips.
  - S6 file commands, including on macOS in the form `shell: stoop sh {0}` twice, asserting `steps.<id>.outputs.v == seen` both times.
  - S7 env lookup.
- Acceptance: green on Ubuntu x86 and arm, macos-latest, macos-15-intel and windows-2025. `--expect-fault`, using the fault-injection build with `STOOP_TEST_NO_BOUND_PRIORS` and `STOOP_TEST_NO_FILE_COMMAND_CHECK`, must report S3 and S6 as FAIL and exits 0 only if they did.
- Depends: C and R.

### T. Tests run under the overlay
- Owns: `tests/**` (except M2's new files), `#[cfg(test)]` modules in files not owned by another slice at the time, ci.yml (new job `tests (overlay)`), and new `tests/tracer_only.txt` (lines of the form `path::fn  Z1|Z2`).
- Rules: 
  1. A test whose subject is ptrace, DTrace or shims pins `--observer ptrace|dtrace`, or `Observer::Ptrace|Dtrace` in-process, and is listed in the manifest.
  2. A shared test passes under both observers. Behaviour that differs by contract (network refusal, socket facts, exec diagnostics) is asserted only when a tracer is the observer, through `support::observer()`.
  3. On macOS, tests that launch an observed run, plus `mount_conformance`, skip with a printed reason unless `STOOP_OVERLAY_TESTS=1`.
  4. No test is deleted in T.
- Acceptance: 
  - The new job runs `cargo test --locked` green on ubuntu-24.04 and ubuntu-24.04-arm with `STOOP_OBSERVER=overlay`, and on macos-latest with `STOOP_OBSERVER=overlay` and `STOOP_OVERLAY_TESTS=1`.
  - Existing jobs stay green unchanged.
  - The ci.yml macOS job, which has no `STOOP_OVERLAY_TESTS`, gains a post-step that asserts `mount | grep -c stoop` is 0. That is the control that no test mounted.
- Depends: A, C, R.

### L1. Linux FUSE launcher and tiers (PR #292, in flight)
- Owns: src/overlay/fuse/**, overlay/fdpass.rs, overlay/host_unix.rs, overlay/launch_linux.rs, new overlay/launch_linux_fuse.rs, the Linux branch of run.rs `launch_overlay`, main.rs (`__fuse_guard` and stale repair), overlay-fuse.yml.
- Contract: §1(h). In L1 every tier keeps the tracer name `overlay-nfs`; L1 does not touch `Provenance` or `overlay_view`.
- Acceptance: per forced tier on Ubuntu x86 and arm, in overlay-fuse.yml.
  - `fuse-sudo`, `nfs-sudo` and `fuse-host` each pass record, skip, rerun, unread-change, and SIGKILL teardown. Within 20 s there is no `fuse.stoop` or `127.0.0.1` line in mountinfo, no process from the run (including a `setsid sleep` grandchild) survives, and the checkout's bytes are unchanged.
  - For `fuse-host`, the teardown check fails when the guard is disabled through a fault-injection switch. That is the control that the check can see a surviving process.
  - `fuse-userns` prints the fall-through message with the uid_map reason on the stock image, and passes the same checks in the job that lifts the AppArmor restriction.
  - All tiers unavailable plus `sh -c 'exit 7'` exits 7 (the exit-code control).
  - Reported with the job link, as published numbers and not as a gate: `/etc/fuse.conf`; whether `sudo cat` and `docker run -v "$PWD":/w` can read the checkout under `fuse-sudo` and under `fuse-host`; the 20,000-file walk and `npm ci` plus Jest per tier with a release build, next to native and `nfs-sudo`.
- Depends: nothing in this list.

### L2. FUSE tiers in the shared proof, and the tracer name
- Owns: overlay-linux.yml, overlay-cli.yml (tier matrix), overlay-cli-proof.sh (tier parameter), nfs/tests.rs, and the lines that set `Trace.overlay_frontend` on the FUSE tiers.
- Contract: §1(a) provenance and §1(h).
- Acceptance: per forced tier on Ubuntu x86 and arm.
  - overlay-cli-proof.sh passes with each of `fuse-sudo`, `nfs-sudo` and `fuse-host` forced.
  - A proof recorded on a FUSE tier carries `overlay-fuse`. A run on `nfs-sudo` reuses it, and a FUSE run reuses an `overlay-nfs` proof (the interchangeability claim in §1(a)).
  - nfs/tests.rs `CONFORMANCE` over FUSE equals native.
  - A no-op command records zero checkout inputs per tier.
  - A second concurrent run does not stack its mount on the first.
- Depends: L1, A, T, M2.

### X. The flip
- Owns: run.rs, main.rs, overlay/mod.rs (`available`, `unavailable_reason`), trace/mod.rs, version.rs, metrics/mod.rs, metrics/stats.rs, mcp/tools.rs, tests affected by the default (windows_untraced.rs, metrics_stats.rs, overlay_windows_unsupported.ps1, provenance.rs), the golden fixture, ci.yml (drop T's duplicate job), overlay-windows.yml, README.md and the §2 site pages.
  - Amendment, 2026-12-10. README.md and the site pages are owned by the release-docs slice, not by X (see §2, Docs). X pulls `docs/s3-overlay-release` instead of editing them.
- Contract: §2.
- Acceptance: 
  - Without flags, Linux x86 and arm, macOS (both, in the Action form) and windows-2025 record `overlay-*` at v2 with contract 2, and the second run skips.
  - windows-2022 runs the command with its exit code and prints a message containing `26100`.
  - `--observer ptrace` records `ptrace-seccomp` on Linux. This is the control that the first check can tell the observers apart. Z1 removes the value.
  - `stoop doctor` exits 0 on hosted runners and exits 1 with reasons under `STOOP_OVERLAY_TIERS=fuse-userns`.
  - The ported planner fixture on a real overlay proof gives `proved, skip`.
  - Every workflow is green.
  - M1's correctness gate, dominance job included, is green at the X head, and `docs/overlay-measurements.md` holds the numbers from that run.
- Depends: all of the above.

### Z1 and Z2
As in §3.

## 5. Proof matrix and gate (M1, dispatched before X)

**Runners:** ubuntu-24.04 (x86), ubuntu-24.04-arm, extra Linux labels A and B (dispatch inputs, skipped when empty), macos-latest and macos-15-intel (Action form, `binary:` input set to the release build), windows-2025, and windows-2022 as the refusal control.

**Corpus** (from the probe): cargo (`cargo clean -p stoop` with warm dependencies), `npm ci --offline` plus Jest, pytest (12 generated modules), make (C program with a header), and a 20,000-file stat/open/read walk. Plus the S1-S7 semantic fixtures, a nested `stoop run` fixture, and on the Linux `fuse-sudo` and `fuse-host` tiers a `docker run -v $PWD:/w` step and a `sudo cat` step, both recorded as observations.

**Numbers per runner, workload and mode,** using release builds (musl or darwin) and N=5 repeats each with a fresh store:
- Modes: native; ptrace (Linux); DTrace on macOS when `sudo -n dtrace -V` works; overlay per forced tier plus the tier picked automatically.
- First (record) run and second (skip) run: median and maximum.
- Startup p50 and p95 over 20 runs of `true`.
- Count of inputs under the roots; the tier and provenance used.
- Dominance violations (Linux).
- Reuse results: Linux fresh, moved and re-cloned; macos-latest and windows-2025 fresh.
- File-command and teardown results.

**Timing sources.**
- Startup is timed by the driver's own clock on every OS: `time.perf_counter()` around each launch, with the driver's working directory outside the fixture root and the child's inside it. The native baseline is the same loop without stoop. Step timestamps from the jobs API have one-second resolution and include the runner's per-step overhead, and a proof's `duration_ms` is the command's time, so neither measures startup. Where a driver-launched overlay run cannot work on an OS, startup is reported as not measured there, with the reason.
- Whole-workload timings: Linux uses the driver's own wall clock. macOS and Windows may use step durations from the jobs API, and the report labels those numbers with the instrument and its one-second resolution.

**Gate.** `gate.py` passes only if every correctness check passes: zero dominance violations, the reuse results, the file-command results, the teardown results, and every record's tracer matching the mode that was asked for. No timing and no count is a threshold (Q1). `report.py` renders the numbers and slice X publishes them.

## 6. Decisions (asked on 2026-12-09)

**Q1, the performance bar for the flip.** Offered: a per-workload bar (the planner's and the delivery owner's recommendation), an aggregate bar, or correctness only. **The maintainer chose correctness only:** "No speed gate: flip on correctness, publish the numbers."

What the maintainer was shown with the question: on the probe's debug builds, `npm ci` plus Jest recorded much slower over NFS than under ptrace. FUSE had not been measured. Only record-role runs pay the cost.

**Q2, a rollback lever.** Offered: keep `STOOP_OBSERVER=ptrace|dtrace` working for one release and delete the tracers afterwards (the recommendation), or flip and delete in the same release. **The maintainer chose the same release:** "As originally planned: flip and delete in the same release. Rolling back means pinning the previous release."

**Q3, hosted Linux and the host-wide tier.** Not asked. The delivery owner told the maintainer in the same form that hosted runners mount FUSE inside the sudo launcher's private namespace (`fuse-sudo`), and that the host-wide rootless mount (`fuse-host`) is the last resort. §1(h) is the result.

**Q4 to Q6, what counts as an input (asked on 2026-12-10, after the independent review).**
- Q4, directory listings. The maintainer first said "listing files and reading files are different beats, I care about the reads, not the lists", then chose in a form, twice: a listed directory stays an input, counting **git-tracked names only**. The maintainer's condition: "as long as you can prevent false negatives ... And zero config". The repository root's listing is never an input (unchanged). No guessing at glob patterns. Where there is no git repository, today's rule stays.
  - Asked a third time on 2026-12-10 about 04:25Z , after the maintainer wrote that quick-run "never cared about listing of files" and that the maintainer was leaning toward not tracking listings. Shown the one case that differs (a pull request that only adds a file a tool finds by scanning a folder), the maintainer chose tracked names again. Settled. Do not ask again.
- Q5, files a command opens inside the repository. The maintainer proposed "we should only ever care about git tracked files". The delivery owner pushed back with the lockfile-only bump and the build output feeding a later step. **The maintainer chose: opened files count whether tracked or not** (today's behaviour).
- Q6, tool directories outside the repository. **The maintainer chose: stop observing them. The repository is the only observed root.** This supersedes the earlier rule that CI observes the checkout plus tool folders (`$HOME/.cargo`, `$HOME/.npm`, `$HOME/.rustup`, `RUNNER_TOOL_CACHE`). Cost stated to the maintainer: a toolchain updated in place at the same path is not noticed.
- Consequences: review findings E7 and F4 are moot; E1 (event payload) is handled through environment relevance, not an extra root; F1 (root listing) is a stated limit.

**Q7 and Q8, tracked files only and `.git` (decided on 2026-12-10 about 05:40Z; Q7 supersedes Q5).**
The maintainer, unprompted, while the macOS refusal in git repositories was open: "I dont mind the fs reaching untracked files. I just dont want it to report on them for pass proof (if thats whats holding up running in a git repo)". Asked in a form to choose the two edges, each with its consequence written next to it, the maintainer chose against the delivery owner's recommendation on both:
- Q7. A file git does not track never counts, even when the command opens and reads it. Consequence shown: a test step that reads build output from an earlier step is skipped when that output changed, unless it also reads the tracked sources. (The lockfile-only bump was shown to the maintainer with Q5.) Settled. Do not ask again.
- Q8. `.git` never blocks a proof and never counts, even when the command reads it. Consequence shown: a commit-message check or a version stamp that reads history is recorded once and skipped on later commits. Settled. Do not ask again.

**Q9, metadata and reads (2026-12-15, supersedes the content rule in T3).** The maintainer directed that only content reads bind file bytes. Discovering a name is separate from reading the file. Q4 still applies to tracked entries added to or removed from a listed directory, including new matches for a glob. The observer sees names, not the caller's pattern.

For a clean nonempty tracked regular file, a metadata-only observation binds presence and the execute bit. A read through any alias wins. A data-capable open can return EOF without a read reaching the mount, even on a nonempty file. Preserve its fingerprint, but only a read supplies environment names. A dirty checkout can change a Git comparison. Keep those checks, protected fingerprints, unsuccessful lookups and the stale-cache refusal. A program that decides from a nonzero size or timestamp alone needs a probe. Older proofs retain their content checks.

The rules that follow, for every slice (call them T and G):
- T1. Where the checkout is a git repository, a path is an input only if the checkout's own index tracks it. An untracked path is never an input, whatever the command did with it: looked it up, stat'ed it, received it from a directory listing, or opened and read it.
- T2. Nothing under a directory that holds no tracked file counts: no file, no listing, no absent name. `node_modules`, `dist`, `target` and `.git` are the usual cases.
- T3. In a directory that holds tracked files, reads count by content and execute bit. Metadata follows Q9. Listings count tracked names (Q4), including listings with attributes. A name the command looked for and did not find stays an input and is compared against Git, so creating the file changes nothing and `git add` makes the command run again.
- T4. The decision is taken when the proof is assembled, from one reading of the index (`input::TrackedNames`). A path is dropped only when it is certainly untracked: where the volume folds case or normalisation, a path that matches a tracked name under folding is kept. If the index cannot be read, the run is not recorded.
- T5. Where the tracked rule does not apply (no `.git` at the checkout root, or a nested repository or submodule at or above the path: `tracked_listing_applies` is false), everything counts as before.
- T6. Outputs do not change. What the command writes inside the repository is recorded as an output whether git tracks it or not, must be in place for a skip, and can be restored with `--restore`. The one exception is `.git` (G1).
- T7 (added on 2026-12-10 after reading PR #323's E2 commit; the delivery owner's call inside Q7). A path that does not count is not forgotten. The proof records its top-most untracked prefix as absent (`a`): one input per untracked directory, or per untracked file in a tracked directory, whatever the command did beneath it. Wherever the tracked rule applies, `a` means "git does not track this path": when the proof is assembled, when it is verified, and in the planner, which answers from the commit tree alone for a path the tree does not hold (so an untracked output of an earlier step does not count either). Content never counts. Adding the path, or anything under that directory, to git makes the command run again, and from that run on it counts. Without this rule a new source file stayed ignored after `git add`, and after later edits, until some other input changed.
- G1. Nothing under `.git` is an input, an output or a reason to refuse. The `it reads .git` refusal is removed, for reads, writes, lookups and listings alike. Two precisions: the restore store keeps its reserved-name checks (a declared output tree that holds `.git` or `.stoop` is not stored, and a stored entry naming one is not restored); and a step whose job is to change the repository itself (fetch, commit, submodule update) is recorded like any other, with what it did under `.git` neither checked for a skip nor restored. The second is a blind spot for the docs.
- G2. Blob ids stay sound: when git's own sources changed during the run (configuration, attributes, the index; the before and after comparison from PR #317), the run's blob ids are dropped and content hashes are used. The run is still recorded.
- G3. A `.git` line in `.stoopignore` is no longer needed and stays harmless.

Blind spots this adds, to be stated in plain words in the docs and the upgrade note: installed dependencies and build output (a step that reads only `node_modules` or `dist` does not run again when they change; the lever is `--probe`, for example on the lockfile); generated code that is never committed; a new source file until it is added to git; git history; steps that change the repository itself. A path that was untracked when a proof was recorded and is added to git later makes the command run again (T7) and counts from that run on. When git cannot list the index (git missing, or it refuses the checkout's ownership), a run in a git checkout is not recorded.

What this changes in the slices: the input assembly and verification (PR #323); the semantics suite's fixtures and cases (M2); the restated `.git` tests (T); the dominance check, which compares tracked paths only and reports the untracked paths the tracer recorded in a separate column (M1); the documentation. The macOS refusal in git repositories goes away with G1 whatever touched `.git` there; the cause is still being attributed.

## 7. Risks, highest first, and what would prove this spec wrong

**Risks.**
1. There is no way back inside the release (Q2). After Z1, a false skip found in the field is fixed forward or avoided by pinning the previous release. The dominance and semantics checks that run before Z1 are the only comparison against ptrace there will ever be.
2. Record runs of npm-like workloads may be several times slower than under ptrace. There is no speed gate (Q1), so that ships, with the numbers published. FUSE had not run through a real mount when this was written.
3. Client caching in NFS or FUSE answers a lookup or stat without calling the server, which would show up as a dominance violation.
4. `fuse-host` mounts host-wide. Without `allow_other`, root and daemons cannot open the mount, and other processes of the same user are recorded through it. It is the last resort, for hosts with neither user namespaces nor passwordless sudo.
5. T is larger than expected. In-process tests cannot run the overlay because the launcher re-executes `current_exe()`.
6. The Windows flip does nothing for Action users until a Windows binary ships.
7. Developer Macs mostly run without a proof: the overlay stands down while the user's shell sits in the checkout root, and the Network Volumes permission may be denied. This is accepted.
8. Steps that use the network are now recorded and can be skipped. Users who relied on the old refusal need `--probe`; the upgrade note in X says so, and S4 documents it in full.
9. Digests must stay stable through Z1 and Z2, or a deletion has changed what a proof says.
10. Planned job skips assume the planned runner's view, which the planner cannot recompute.
11. Nested `stoop run` under the overlay is untested; M1 adds a fixture.

**What would prove this spec wrong.**
- The dominance check cannot pass without weakening rules D1 to D3.
- Hashing the checkout by role instead of path produces a false skip in M1 or M2.
- A FUSE tier fails the SIGKILL teardown test.
- An S6 check shows the runner reading a file-command file during the step.
- FUSE is slower than NFS on release builds. The tier order then changes as §1(h) says.

## 8. Facts

**Verified in code or logs.**
- View hash contents and current overlay matching: run.rs:6602-6638, 6488-6497, 5005-5008.
- `is_current` rejects any proof with a contract: trace/mod.rs:119-127.
- Planner gate order: eval.rs:433-443; version constants in version.rs:6-18.
- Blob-id fallback: eval.rs:212-220, 302-305. The epoch is captured only in `trace_scope` (run.rs:6447-6451), never on the overlay path (run.rs:6883-6889, 7550-7555).
- Tracers' file-command refusal: linux.rs:4522-4543 and macos.rs:3258-3278. The overlay only records the changed paths: recorder.rs:102-104.
- The env heuristic matches any basename: recorder.rs:52-57.
- ptrace's prior promotion: run.rs:7109-7124, 7171-7178. Reuse verifies outputs: run.rs:5150-5160.
- `src/hook` is placeholder parsing: hook/mod.rs:1, registry.rs:327, run.rs:5907. Sockets come only from linux.rs:4169.
- The untraced fallback: run.rs:5882-5900, 3420-3438. Windows exit 2: run.rs:2885-2897; build floor at launch_windows/runner.rs:45.
- `allow_network` presence required at eval.rs:738-740 and compared at run.rs:5043, 5085, 6156.
- `trace::supported` gates: main.rs:1408, metrics/mod.rs:111, mcp/tools.rs:522. Doctor: main.rs:218-275.
- The ungated macOS mount test: nfs/tests.rs:314. Default store: run.rs:209-210. `lookup_until(..., false, ...)` at run.rs:3566.
- `--observer` is absent from v0.7.0 and `--allow-network` present (checked with `git show` on the tags). No Windows release target: release.yml:64-70, release.js:1-4.
- The AppArmor block, `/dev/fuse` permissions and setuid `fusermount3`: logs of run 48396387195. PR #292's contents and description: `git diff` and `gh pr view`.

**Taken from the brief, the survey or the probe report without my own check.**
- All probe measurements and results.
- The macOS occupancy measurement in the Action form.
- #295's review state.
- That consumer pull-request jobs run in check role (the survey read role.js; I did not read the consumer's workflows).
- The surveys' test, workflow and docs classifications and line ranges.
- FUSE `allow_other` semantics, not measured.
- The brief's line counts. I spot-checked only `src/trace` (19,045).
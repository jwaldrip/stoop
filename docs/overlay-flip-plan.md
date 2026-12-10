# Plan: make the overlay the only observer

**Status: requirements for a future release.** This is a working plan, not a description of the released binary. The current design and its open faults are in [overlay-observer.md](overlay-observer.md). References to X, Z1 and Z2 below name planned changes. They must ship together in one release.

This plan carries the decisions and requirements from the amended S3 specification. The input and root decisions of 2026-12-10 supersede earlier proposals to observe tool directories or count every name in a git directory listing.

## Sequence

1. Finish the wave 3 correctness work, including the tracked-name listing policy, event payload handling, launcher fixes and the permanent semantics suite. The owner's gate requires that suite to pass on all three operating systems on main before Z1. On 2026-12-10 it did not pass on macOS: cases S3, S4 and S5 were refused with `it reads .git`. The rootless sandbox hang is unresolved and must be settled, or the owner must change the gate, before the release matrix can pass.
2. Run the release-build matrix on the tree to be flipped. Pass its correctness gate and archive its results. Generate the measurements rather than entering performance figures by hand.
3. Land X, the default switch, without a release version bump.
4. Prepare Z1 and Z2 in that order. Land the two deletion pull requests through one integration merge, so main never holds the state between them.
5. Make the release version bump only after Z2. Publish one release containing X, Z1 and Z2. Do not release or bump the version between X and Z2. Rolling back means pinning the previous release of both the binary and the Action.

Each Z1 and Z2 commit must compile on Linux, macOS and Windows. Before X lands, tell the release owner that X changes the default, Z1 and Z2 delete the tracers and shims, all three changes cause one cold start, and no intermediate version bump is allowed.

## Proof contract and prerequisites

Observe the checkout, not tool directories outside it. The proof covers operations received through the served view; it does not cover network traffic, time, randomness or native paths that bypass the view. Treat a toolchain updated in place outside the checkout as unobserved.

- Record an opened checkout file by content whether or not git tracks it, subject to `.stoopignore` and the rule for reading the run's own output. Record absent lookups and attributes the command receives.
- For names-only directory listings inside a git repository, record git-index names subject to ignore rules. Exclude untracked and generated names from that listing until git tracks them. Keep all names outside git and in nested repositories. Never record the checkout root listing. Do not guess glob patterns.
- Apply the existing environment relevance rule, including the event payload when `GITHUB_EVENT_PATH` is relevant.
- Bind a read file's prior content when the command changes it. Verify changed GitHub Actions file commands and refuse a proof when their contents differ or cannot be verified.
- Preserve the checkout-relative view hash, hidden-store policy and Windows path-mode policy. Moving or re-creating a checkout must keep the same view when the observed roots and policy are equivalent. A changed policy must change the view. Overlay provenance must include OS, architecture, observer version and contract.
- Permit planning only for supported Linux overlay proofs meeting the overlay version and contract floor. Preserve the planner's explicit assumption that it cannot recompute the runner's view or observe external state.
- Produce input blob IDs when the Linux attribute epoch permits it. Invalidate that shortcut when watched attribute paths, git metadata or relevant hard-link identities change. A missing blob ID must fall back to hashing the blob.
- Keep the environment heuristic for `env` and `printenv` limited to canonical PATH directories. Keep the existing command-text and input-script detection.

For the view, hash `stoop-overlay-view-3` followed by a zero byte, the field `checkout`, each further canonical root in sorted order, and the policy field. Encode each field as its byte length in little-endian `u64` followed by its bytes. Sort and deduplicate policy lines. The hidden proof store contributes a `hide <root-index> <relative-path>` line only when it is inside an observed root; Windows also includes its path-mode policy. Do not hash checkout device, inode, volume serial, file ID or absolute checkout path. Until Z2, keep a selected shim home as a further root. Once Z2 removes it, the checkout is the only root.

Overlay provenance must use `overlay-fuse`, `overlay-nfs` or `overlay-smb`, with the running OS and architecture, the overlay version and contract 2. Linux FUSE and NFS proofs may be reused across frontends because both record through the same host. Preserve `PROOF_VERSION`; the view domain change makes old overlay views miss. Set the planner's minimum overlay version to 2 and reject lower versions with `recorder too old: re-record`. Reject other unsupported provenance with `proof uses an unsupported platform or tracer`.

Capture `GITHUB_OUTPUT`, `GITHUB_ENV`, `GITHUB_PATH`, `GITHUB_STATE` and `GITHUB_STEP_SUMMARY` before launch and compare their final bytes after teardown. Refuse when a file changes or cannot be verified, including a file larger than 16 MiB. Keep unchanged and unrelated writes as controls.

On Linux, try `fuse-userns`, `fuse-sudo`, `nfs-sudo`, then `fuse-host`; let `STOOP_OVERLAY_TIERS` restrict or reorder attempts. Each tier must mount every root before starting the command. A failure after the child starts must never trigger a second launch. If release-build measurements show FUSE slower than NFS, move `nfs-sudo` ahead of `fuse-sudo` and publish the measured order.

`fuse-userns` uses private user, mount and PID namespaces. `fuse-sudo` uses the private sudo launcher and passes its FUSE descriptor to the unprivileged server. `nfs-sudo` uses the private NFS launcher. `fuse-host` uses `fusermount3`, per-root locks and a guard that kills descendants and unmounts if stoop exits unexpectedly. Repair stale host mounts on startup. Construct the host before mounting and resolve the command's working directory through the mount. Any server shutdown that leaves an outstanding request must refuse the proof.

## X: flip the default

### Observer and failure behavior

- Make `auto` select the overlay on Linux and macOS, and on Windows build 26100 or later. Make `--observer overlay` equivalent to `auto` in the release.
- Before the child starts, if the overlay cannot start, print `stoop: not traced (overlay could not start: <reasons>); running without a proof`, run the command once and return its exit code. Include one reason per attempted Linux tier. On an unsupported Windows build, name build 26100 and run without a proof instead of exiting 2. Keep the macOS stand-down reason.
- After the child starts, report observation or teardown failure as `stoop: not recorded: <reason>`. Keep the `not traced` prefix and MCP `traced` field for schema and parser stability.
- Keep the old observer selections only on the unreleased intermediate tree, for the dominance job and tracer tests. They are removed in Z1 and are not a release rollback lever.
- Change the unavailable message to `the overlay observer needs Linux, macOS, or Windows build 26100 or later`. Move the job journal, metrics and MCP availability callers from the tracer availability check to the overlay availability check.

### CLI, doctor and proof format

- Accept `--allow-network` without effect. Record `allow_network: Some(true)` in overlay proofs, skip the old comparison for proofs with a view, and state in help that the overlay does not track the network.
- Print one notice when `STOOP_MACOS_TRACE` is set, saying it is ignored. Until Z1, read `STOOP_DTRACE_*` only for tests that select DTrace; after Z1 ignore those variables without a notice. Preserve shim settings and hook evidence until Z2.
- Make `stoop doctor` run an overlay self-test in a scratch root and confirm it recorded the content of `probe`. Test every Linux tier separately. On macOS, give a Network Volumes permission hint when `mount_nfs` is refused. On Windows, report the build number. Exit successfully when a tier or the platform self-test passes. Remove tracer diagnostics in X; retain shim diagnostics until Z2.
- Set `OVERLAY_VERSION` to 2. Make old overlay proofs miss and old tracer proofs report `provenance changed`, so they are re-recorded once. Old proof files must still load and remain eligible for age-based pruning.
- Add `tests/fixtures/overlay/golden-proof.json` and assert its digest and signature. Keep both unchanged through Z1 and Z2.

### Release surface

Update the README, site and Action descriptions with the release behavior; update the CLI usage and MCP tool descriptions in the same work. Land the release-state documentation through the same integration merge as Z1 and Z2, not with X alone. Explain the one-time re-recording, removed observers, network and probe behavior, loss of overlay skips on `ubuntu-slim`, and rollback by pinning the previous binary and Action release. Generate `docs/overlay-measurements.md` from the release gate and link it from the README and how-it-works page. Keep action examples on published release tags until the release session updates them.

Do not claim a Windows Action release exists until its release build and Action target are actually available. [Issue #320](https://github.com/jwaldrip/stoop/issues/320) tracks native checkout paths that bypass the mapped drive.

For X acceptance, prove record then skip with overlay provenance and contract 2 on Linux, macOS and supported Windows. Prove the unsupported Windows command runs once with its own exit status and the build-floor message. Before Z1, use an explicitly selected ptrace run as a control. Prove `stoop doctor` succeeds on supported hosted runners and fails with reasons when only an unavailable tier is selected. Exercise planning against a real overlay proof, generate the measurements at the X head, and pass every required workflow.

## Z1: remove the tracers

Before Z1 merges:

1. Pass the matrix correctness gate, including the Linux dominance comparison, on a tree identical to the tree onto which Z1 merges. That tree must contain X. Archive its artifacts as `overlay-dominance-final` and link the run from the pull request.
2. Pass the permanent semantics suite on all three operating systems on main.
3. Name the last main commit that still contains the tracers in the Z1 pull request.

Z1 must not wait for a separate release or consumer pipelines. The dominance comparison must run before deletion because ptrace is its oracle.

Apply these commits in order:

1. Remove `STOOP_OBSERVER` and the `ptrace` and `dtrace` values of `--observer`. Keep `auto` and `overlay`; reject other values as ordinary usage errors. Do not add a removal notice for the unreleased development selections. Mark every Z2-labelled test that selects a tracer as ignored with reason `removed in Z2`; Z2 deletes those tests. Record them in `tests/tracer_only.txt` with `path::fn  Z2  tracer`.
2. Delete consumers of tracer-only fields: socket assembly, `landing_verified`, `atomic_landings`, `magic_links`, `consumed`, the `execs` diagnostic, DTrace diagnostic dispatch, `tracer_armed`, `observe_runners` and `observe_reads`. Remove the constant `record` parameter from `lookup_until`.
3. Delete `src/trace/linux.rs`, `src/trace/linux/`, `src/trace/macos.rs`, `src/trace/macos/` and `src/hook/registry.rs`. Remove `Scope`, `supported`, `current_tracer`, `TRACER`, `Provenance::{dtrace,is_current}`, `ExecEvent`, `AtomicLanding`, `SocketRootSnapshot` and the tracer-only trace fields. Remove `TRACER_VERSION`, `MIN_PLANNABLE_RECORDER_VERSION`, the ptrace planner branch and `SOCKET_*` input IDs. An unknown input ID must verify as changed, with a test.
4. Delete `tests/tracer_errors.rs`, `tests/macos_diagnostic.rs`, `tests/macos_record.rs`, `tests/normalize_recorder_fixtures*.py` and Z1 entries in `tests/tracer_only.txt`. Remove the DTrace CI job, the Linux x32, userfaultfd and traced-budget steps, and the tracer modes and dominance job from the overlay matrix. Remove the dominance checker and its tests after archiving the final run. Correct tracer documentation. Make the Action's `dtrace` input a no-op that prints one notice.

Keep `Trace` fields used by the overlay, including `touched`, `seen`, `listings`, `overlay_*`, `footprint`, `bound_priors`, `written`, `created_dirs`, `keys`, `priors`, `oid_epoch`, `oid_attrs_changed`, `file_command_writes`, `unsound`, `unplannable`, `status` and the shim fields needed until Z2. Keep `Touch`, `ExitKind`, overlay provenance, `identity`, the overlay and proof versions, the plannable floor, `hook/{mod,config,store}.rs`, the sandbox and guard helpers, the fault-injection feature and `libc`.

## Z2: remove runtime shims

1. Remove shim integration from the run, CLI and view. If `STOOP_SHIMS` is set, print one removal notice.
2. Delete `src/shim/**`, `shims/**`, the trace shim fields and `ShimActivity`, and runtime-hook evidence joins in environment relevance and write targets. Make `stoop prune --shims` exit 2 with a removal message.
3. Delete `tests/shim_*.rs`, `tests/common/shim.rs`, `tests/fixtures/shim/**`, the Z2 manifest entries and the shim core, Node and Python workflows. Correct runtime-hook documentation.

After Z1 and Z2, the golden digest and signature must match X. An old ptrace proof must report `provenance changed` and be re-recorded, not crash. After Z1, a source and test search for `ptrace`, `seccomp`, `dtrace` and `STOOP_MACOS_TRACE` must find only the removal notice, the old-proof fixture and their tests. After Z2, a search for `shim` and `STOOP_SHIM` must find only the Action fallback wrapper and its test and the removal notice.

## Matrix and correctness gate

Use release builds on hosted `ubuntu-24.04`, `ubuntu-24.04-arm`, `macos-latest`, `macos-15-intel`, `windows-2025` and `windows-2022` as the unsupported-build control. Allow extra Linux runner labels as explicit inputs.

Run the cargo build, offline npm and Jest, pytest, make and filesystem walk fixtures, the semantic cases, and nested `stoop run`. On Linux also observe `docker run` and `sudo cat` against the private sudo and host-wide FUSE tiers. Run native, ptrace, DTrace where available, every forced overlay tier and the automatically selected tier. Read each proof and fail if the recorded observer differs from the requested mode.

Use five repeats with a fresh store per runner, workload and mode. For startup, take p50 and p95 over 20 runs of `true`. The filesystem walk covers 20,000 files. Use the release-build driver clock for startup on each OS, with the driver's working directory outside the fixture and the child's inside it. Measure the native baseline with the same loop. Do not substitute a proof's `duration_ms` or job-step timestamps for startup timing.

Compare ptrace and overlay inputs from byte-identical fixtures. For every ptrace input inside the observed roots, require at least one of:

- An overlay input of equal or stronger class, with equal IDs when their classes match and compatible kinds when they differ. Order absence, kind, directory listing, then file or link content.
- For a missing path, an absent proper path-component ancestor in the overlay proof.
- A bound overlay prior equal to the tracer input, with the same value in overlay inputs or outputs.

Treat a conflicting value as its own violation. Extra overlay inputs are allowed. Prove the checker rejects a removed absent ancestor, content weakened to kind, and a changed output without the required bound input.

Require zero dominance violations, passing reuse on fresh, moved and re-cloned checkouts where applicable, file-command results, teardown results and correct observer provenance. Run the permanent semantic cases for absent ancestors, read then rewrite, counters, attribute lookups, directory listings, file commands and environment lookup. Exercise fault-injection controls for the counter and file-command cases. Any correctness failure blocks X. No timing or input count is a threshold.

Collect first-run and skip-run medians and maxima, startup percentiles, input counts, tier, provenance, dominance and teardown results. Use the driver's clock for Linux workloads and startup. If macOS or Windows workloads use job-step durations, label their instrument and resolution. Report an unmeasurable case with its reason. Publish the generated report with X.

## Decisions

### 2026-12-09

**Q1, performance gate.** Jason chose correctness only: "No speed gate: flip on correctness, publish the numbers." The matrix still measures and publishes results. No performance threshold blocks the flip.

**Q2, rollback.** Jason chose the flip and deletion in one release: "As originally planned: flip and delete in the same release. Rolling back means pinning the previous release."

**Q3, Linux tier order.** The delivery owner chose and told Jason that hosted runners use the private sudo FUSE tier when rootless namespaces are restricted. Host-wide rootless FUSE is last. The choice was communicated without a separate question.

### 2026-12-10

**Q4, directory listings.** Jason said "listing files and reading files are different beats, I care about the reads, not the lists". He chose to keep listed directories as inputs, counting git-tracked names, on the condition "as long as you can prevent false negatives ... And zero config". After being shown the case of a pull request adding a file that a tool discovers by scanning, he chose tracked names again. Keep the root listing out. Where there is no git repository, retain all names. Do not infer glob patterns.

**Q5, opened files.** Jason proposed "we should only ever care about git tracked files". After the lockfile-only and generated-build-input cases were presented, he chose to count opened files whether tracked or not.

**Q6, outside tool directories.** Jason chose to stop observing tool directories. The checkout is the observed root; a toolchain updated in place at the same path is not noticed. The event payload is handled through environment relevance, not by adding another root.

## Risks and stop conditions

- A false skip after deletion requires a forward fix or pinning the previous release. The archived dominance comparison is the last comparison against ptrace.
- FUSE or NFS client caching may answer an operation without reaching the server. A dominance violation must block the flip.
- `fuse-host` is host-wide. Other processes of the same user can be attributed to the run, and lack of `allow_other` affects access by root and daemons.
- Tests that run observers in-process can differ from tests that launch a new executable. The suite must prove the observer actually selected.
- Planned skips assume the target runner's view because the planner cannot recompute it.
- Before the Windows release, resolve the mapped-drive bypass and provide a Windows release artifact. Until then, do not claim Action users on Windows receive the flip.
- As of 2026-12-10, the macOS git-checkout refusal and the rootless sandbox npm hang are open. A passing non-git fixture or a successful cargo run does not prove either path fixed.
- Stop and correct the design if a FUSE tier fails teardown, if the checkout view hash permits a false skip, if a file-command fixture shows the runner reading a command file during the step, or if the dominance rules can pass only by weakening them.

# Overlay observer design

This is a historical design snapshot of the named wave 3 commit, not the current observer selection. In the Z1 tree, the overlay is the only observer; `auto` and `overlay` select it, and the former development selectors are removed.

This record describes the overlay as it stands at commit `2d14b0ce`, the head of the wave 3 integration branch ([PR #326](https://github.com/jwaldrip/stoop/pull/326)) when this revision was written. The source under `src/` and `tests/` at that commit is the same as at `2d2d07e6`; the later commit changes only `scripts/overlay-cli-proof.sh`. `origin/main` at `dc04f34f` does not have this code yet: its overlay source is the wave 2 integration at `b3c7b538`. The released observer is still the syscall tracer: ptrace on Linux, and DTrace on macOS only when `STOOP_MACOS_TRACE=dtrace` is set. On this commit, `--observer overlay` selects the overlay. `auto` uses the tracer on Linux. On macOS, `auto` runs without a proof unless `STOOP_MACOS_TRACE=dtrace` is set (`observer_available` in `src/run.rs`, lines 6548 to 6550; `supported` in `src/trace/mod.rs`, lines 50 to 60). The default changes only in the release described in [the flip plan](overlay-flip-plan.md).

A claim that depends on an open pull request names that pull request. A requirement that the flip adds, and that this commit does not have, is marked as a requirement.

## The observed view

The overlay serves the checkout to the command through a filesystem mount. Each request the command makes reaches a `Host` implementation, which records it and writes through to the real checkout. Before a write, the host saves the path's prior state, so a failed or killed command leaves the checkout as the command left it. The protocol frontends (NFS on Unix, the FUSE server on Linux, SMB on Windows) turn client requests into `Host` calls and record nothing themselves (`src/overlay/mod.rs`, lines 108 to 113).

At that snapshot, the checkout was the observed root and the runtime-hook home could be a second root. The current overlay observes only the checkout; tool directories such as `~/.cargo` are outside the view.

The proof claims that everything the command read through the view was recorded. The overlay is not a sandbox, and it does not stop a command from reading other paths (`src/overlay/mod.rs`, lines 12 and 13).

## Serving the checkout

### Linux

The launcher tries four tiers in order. A tier that fails before the command starts, with its teardown complete, hands over to the next tier. A command that has started is never launched again.

| Tier | Needs | Scope |
| --- | --- | --- |
| `fuse-userns` | `/dev/fuse`, and permission for user, mount and PID namespaces | Private to the run |
| `fuse-sudo` | `/dev/fuse`, and passwordless `sudo -n` | Private to the run |
| `nfs-sudo` | Passwordless `sudo -n`, and a loopback NFS mount | Private to the run |
| `fuse-host` | `/dev/fuse` and `fusermount3` | Visible to the whole host; last resort |

`STOOP_OVERLAY_TIERS` restricts and orders the tiers, for diagnosis. `STOOP_DEBUG` prints each tier that fails and the reason (`launch_linux_overlay` in `src/run.rs`, from line 7077).

### macOS

stoop serves the checkout over NFS through a Unix socket and mounts it with `/sbin/mount_nfs` (`src/overlay/launch_unix.rs`, lines 135 and 501). A guard process supervises the command and removes the mount. When macOS denies access to the mount, the launcher asks for the terminal or agent app to be allowed under Network Volumes (`src/overlay/launch_unix.rs`, line 755).

On 2026-12-10 the semantic probe ran on Apple silicon and Intel hosted runners. Cases S1, S2, S6 and S7 passed on both. Cases S3, S4 and S5 were refused with `not recorded: it reads .git` on both, and each job reported `overall: FAIL` before it was cancelled. The probe is on the branch `probe/s3m2-macos`, not in this commit.

A file-system capture matched to the server's request log (probe run 48479214023, jobs 148922286049 and 148922286500) identifies the reader as `fseventsd`, the macOS file-event daemon. After files are created in a repository, it walks the new tree. The mount covers the checkout for every process on the machine, so its lookups and listings under `.git` reach the server, and the command never names `.git`. In probe run 48475744577, whose runs started after the files were created, every case recorded and skipped. PR #323 removes the `.git` refusal under the owner's decision Q8, so that refusal does not apply once it merges.

Recording in a git checkout on macOS is unproven until a macOS run on a tree with PR #323 has passed.

### Windows

stoop serves the checkout through its built-in SMB server. The command runs from a mapped drive that corresponds to the checkout. The overlay needs Windows build 26100 or later (`src/overlay/launch_windows/runner.rs`, lines 43 to 50). Absolute paths in arguments or the environment can still name the original checkout, and the mapped drive does not cover them. [Issue #320](https://github.com/jwaldrip/stoop/issues/320) tracks this gap, and it blocks adding a Windows release target. `release.yml` has no Windows target, so no published release carries a Windows binary.

On 2026-12-10 the probe's S1 to S7 cases passed on windows-2025. windows-2022 is below the build floor.

### Launch failures

Before the command starts, a failed launch prints `stoop: not traced (<reason>); running without a proof`, and the command runs. Its exit status is returned (`src/run.rs`, line 5943). On Linux, the reason lists one entry for each tier attempted. A failure after the command has started cannot produce a proof.

On this commit, an explicit `--observer overlay` on a Windows build below 26100 exits with status 2 without running the command (`src/run.rs`, line 2929). The flip replaces that with the run-without-proof behavior.

Two open items keep this from being reliable: the rootless sandbox problem under [Hosted runners and containers](#hosted-runners-and-containers), and the launch checks in [PR #321](https://github.com/jwaldrip/stoop/pull/321), which hold checks and partial fixes and are not complete.

## Inputs

Each read the command makes through the view is an input. The rules in the list below are the owner's decisions Q4 to Q8 (see Decisions). They are in [PR #323](https://github.com/jwaldrip/stoop/pull/323), which is open. The paragraph after the list describes the wave 3 tree, which does not have them yet.

The rules in PR #323:

- T1. In a git repository, a path is an input only if the checkout's own index tracks it. An untracked path is never an input, whatever the command did with it: looked it up, stat'ed it, received it from a directory listing, or opened and read it.
- T2. Nothing under a directory that holds no tracked file counts: no file, no listing and no absent name. `node_modules`, `dist`, `target` and `.git` are the usual cases.
- T3 (amended by [Q9](overlay-flip-plan.md#6-decisions-asked-on-2026-12-09)). A tracked file read by the command counts by content and execute bit. A metadata-only observation can instead bind the presence and execute bit of a clean, nonempty tracked regular file. A listing counts by its tracked names. A name the command looked for and did not find stays an input and is compared against Git, so creating the file changes nothing and `git add` makes the command run again.
- T4. The decision is taken when the proof is assembled, from one reading of the index. A path is dropped only when it is certainly untracked. Where the volume folds case or normalisation, a path that matches a tracked name under folding is kept. If the index cannot be read, the run is not recorded.
- T5. Where the tracked rule does not apply, everything counts as before: when there is no `.git` at the checkout root, or when a nested repository or submodule sits at or above the path.
- T6. Outputs do not change. What the command writes inside the repository is recorded as an output whether git tracks it or not, must be in place for a skip, and can be restored with `--restore`.
- T7. A path that does not count is not forgotten. The proof records its top-most untracked prefix as absent from git: one input per untracked directory, or per untracked file in a tracked directory, whatever the command did beneath it. Content never counts. Adding the path, or anything under that directory, to git makes the command run again, and from that run on it counts. Where the tracked rule applies, the absent input means that git does not track the path. The same meaning holds when the proof is assembled, when it is verified, and in the planner. The planner answers such an input from the commit tree alone, so an untracked output of an earlier step does not count either.
- G1. Nothing under `.git` is an input, an output or a reason to refuse. Reads, writes, lookups and listings are treated alike. Two precisions. The restore store keeps its reserved-name checks: a declared output tree that holds `.git` or `.stoop` is not stored, and a stored entry naming one is not restored. A step whose job is to change the repository itself (fetch, commit, submodule update) is recorded like any other, and what it did under `.git` is neither checked for a skip nor restored. A `.git` line in `.stoopignore` is no longer needed and stays harmless.
- G2. Blob ids stay sound. When git's own sources change during a run (configuration, attributes or the index), the run's blob ids are dropped and content hashes are used. The run is still recorded. The before and after comparison that detects the change is in [PR #317](https://github.com/jwaldrip/stoop/pull/317).

On the wave 3 tree, the rules above are not in the code. Every file the command reads counts by content, whether git tracks it or not. A lookup that finds nothing counts, so creating that name later makes the run repeat (`lookup_entry` in `src/overlay/host_unix.rs`, from line 1945). A directory listing records the directory. On Unix, it records the entries as well only when the listing returns attributes (`list` in `src/overlay/host_unix.rs`, line 870, and `lookup_entry`, line 1945). On Windows, it records each entry it returns, because the Windows host records every entry it looks up (`src/overlay/host_windows.rs`, lines 1220 to 1233 and 1723). FUSE listings return names only (`src/overlay/fuse/dispatch.rs`, line 240). NFS listings carry no attributes (`src/overlay/nfs/dispatch.rs`, line 56). SMB listings request attributes (`src/overlay/smb/files.rs`, line 810). The checkout root's listing is never an input for a whole-command proof. The production path passes `RootListing::Drop` (`src/run.rs`, lines 7561 and 7858). A change only to a file's modification time does not make the run repeat. A content change does. Environment variables follow the existing relevance rule (`src/env_relevance.rs`). The GitHub Actions event payload is not yet an input: how `GITHUB_EVENT_PATH` counts is part of PR #323. Today a `.git` access is refused with `not recorded: it reads .git` (`src/run.rs`, lines 7976 to 7982), and PR #323 removes that refusal. A command that inherits a writable file or directory from its caller runs with no check. PR #321 adds that check; the wave 3 tree handles only the MCP status descriptor (`src/main.rs`, lines 1572 to 1597).

## Limits

- Not tracked: network traffic, the clock and randomness. A step that depends on the network can be recorded and skipped. Name the external state with `--probe CMD` (`src/main.rs`, line 130). `--allow-network` is still accepted. The flip makes it a no-op.
- Not tracked: reads outside the checkout, including tool directories such as `~/.cargo`, `~/.npm`, `~/.rustup` and `RUNNER_TOOL_CACHE`. A toolchain updated in place at the same path is not noticed. On Windows, absolute paths that bypass the mapped drive are not seen.
- A change that another process makes during the run is compared with what the command read when the run ends. A difference refuses the proof. A change reverted before the run ends leaves no trace.
- Not tracked: permission bits other than the execute bit, owners, timestamps, free space, filesystem type, the absolute checkout path, and relationships between hard-linked inodes. The content ID records whether any execute bit is set (`src/input.rs`, lines 107 and 208). The owner accepted the rest as review risks.
- On `fuse-host`, another process of the same user can reach the mount, and its reads are attributed to the run. On macOS the mount covers the checkout for every process on the machine, so their reads are attributed to the run as well.
- Untracked files (PR #323, Q7). A step that reads only installed dependencies or build output does not run again when they change, because it never reads the inputs that changed. For example, a step that reads only `node_modules` does not run again after a lockfile-only bump, because it never reads the lockfile. A test step that reads only `dist` is skipped when `dist` changed. Generated code that is never committed, and a new source file that waits until it is added to git, have the same effect. The lever is `--probe`, for example `--probe 'git hash-object package-lock.json'` on the step that depends on installed packages. Adding that path, or anything under its directory, to git makes the command run again, and from that run on it counts (T7).
- Git history (PR #323, Q8). A commit-message check, a changed-files script or a version stamp that reads `.git` is recorded once and skipped on later commits. Leave such a step unwrapped, or give it a probe (`--probe 'git rev-parse HEAD'`).
- System services on macOS (measured on the probe runs). The macOS file-event daemon and the search indexer can inspect a tracked file during a run. Their lookups can add presence checks even when the command never touched the file.
- Metadata (Q9). Tools that decide what to read based on file size or modification time can skip after a committed edit to a file they only inspected. Use a probe for the attribute the tool relies on. Empty files, unstaged changes and inputs whose index identity is uncertain keep stricter checks.
- Inherited descriptors (PR #321, not in the wave 3 tree). A command that inherits a regular file or a directory inside the repository from its caller runs without a proof, with a message that names the descriptor and the path. Standard output is almost always a pipe and is unaffected, and so is a redirect inside the wrapped command.
- Repository-changing steps (PR #323, G1). A step whose job is to change the repository itself, such as a fetch, a commit or a submodule update, is recorded like any other. What it did under `.git` is neither checked for a skip nor restored.
- No Git index (PR #323). When git cannot list the index (git is missing, or it refuses the checkout's ownership), a run in a git checkout is not recorded. The reason reads `cannot list the Git index`.

## Recording refusals

In each case below the command still runs, and no proof is recorded.

- A change to a GitHub Actions file command. The files are `GITHUB_OUTPUT`, `GITHUB_ENV`, `GITHUB_PATH`, `GITHUB_STATE` and `GITHUB_STEP_SUMMARY`. A changed file gives `it wrote a GitHub Actions file command`. A file that cannot be read, is not a regular file, or is larger than 16 MiB gives `cannot verify GitHub Actions file command <NAME>` (`src/gha/file_commands.rs`, from line 5; `src/run.rs`, line 7029).
- A file whose content changed while its size and modification second stayed equal, when an earlier proof recorded its content (`src/run.rs`, lines 6336 and 7456).
- A repository path, or a symlink target, with bytes that are invalid UTF-8 (`src/run.rs`, lines 7887 to 8055).
- A write to `.stoopignore` (`build_outputs` in `src/run.rs`, from line 7675).
- A recorder limit: 2^20 paths (`src/overlay/recorder.rs`, line 10), or a listing with more names than the trace accepts. The message names the limit.
- Other evidence failures, such as a failed probe or a failed teardown, also prevent a proof (`launch_overlay` in `src/run.rs`; `src/run.rs`, line 5993).

Not in this commit: a file replaced while the command holds it open and then reads it; a writable or directory descriptor inherited from the parent (PR #321); on macOS, a process started by the command that is still alive when the command exits. The owner's plan places these in wave 3.

## Filesystem differences by tier

The table shows what the mount does differently for each way of serving the checkout. "Not established" means the tree does not settle the behaviour; it does not mean the behaviour fails. "Yes" and "no" describe what the code does on the wave 3 tree. Cells tagged PR #316 are measured results from that pull request's conformance check (run 48477478709), not wave 3 behaviour. The notes below the table give the evidence.

| Behaviour | fuse-userns | fuse-sudo | nfs-sudo | fuse-host | macOS | Windows |
| --- | --- | --- | --- | --- | --- | --- |
| Unix socket: connect across the mount edge (note 1) | not established | not established | not established | not established | not established | not applicable (note 2) |
| Unix socket: node created inside the mount (note 2) | yes | yes | yes | yes | yes | refused |
| `O_TMPFILE` (note 3) | not established | unsupported (PR #316) | unsupported (PR #316) | unsupported (PR #316) | not applicable (Linux flag) | not applicable (Linux flag) |
| `RENAME_EXCHANGE` (note 4) | not established | yes (PR #316) | unsupported (PR #316) | yes (PR #316) | not established | not applicable (Linux call) |
| `RENAME_NOREPLACE` (note 4) | not established | not established | not established | not established | not established | not applicable (Linux call) |
| Hard link across the edge (note 5) | EXDEV between exports | EXDEV between exports | EXDEV between exports | EXDEV between exports | EXDEV between exports | error 17 between exports |
| Private PID namespace (note 6) | yes | yes | yes | no | no | no |
| One request at a time per mount (note 7) | no on this tree; yes after PR #315 | no on this tree; yes after PR #315 | one per connection | no on this tree; yes after PR #315 | one per connection | one per SMB client connection |

1. Unix sockets across the edge. The launcher connects only to its own control sockets (`src/overlay/launch_linux.rs`, line 656; `src/overlay/launch_unix.rs`, line 1002). No test connects to a socket on either side of the mount edge. The owner's earlier runs reported sockets across the edge as unavailable. No log in the tree records that, so the table keeps "not established". A socket outside the checkout is reached by its host path directly, and the proof does not record that connection.
2. Socket nodes. FUSE creates them (`src/overlay/fuse/dispatch.rs`, lines 340 to 342; `src/overlay/host_unix.rs`, line 1074). The NFS frontend creates them for MKNOD type 6 (`src/overlay/nfs/namespace.rs`, lines 98 to 104). Windows refuses socket and FIFO nodes (`src/overlay/host_windows.rs`, lines 1508 to 1509).
3. `O_TMPFILE`. On the wave 3 tree, no code under `src/overlay` or in the tests refers to it. The FUSE create handler reads only `O_EXCL` and `O_TRUNC` (`src/overlay/fuse/dispatch.rs`, lines 491 to 515), and an unknown operation returns `ENOSYS` (line 518). PR #316 measures it: the native filesystem returns ok, and the overlay returns unsupported on fuse-sudo, nfs-sudo and fuse-host (run 48477478709, jobs 148916500734, 148916500839 and 148916500678). The fuse-userns tier is not established.
4. Renames. On the wave 3 tree, the FUSE server passes the flags to the host (`src/overlay/fuse/dispatch.rs`, lines 369 to 390; the host call is at line 387). The Unix host accepts the flag bits and calls `renameat2` on the checkout (`src/overlay/host_unix.rs`, lines 1136 to 1147 and 1221 to 1226). On macOS the host maps the exchange flag to `RENAME_SWAP` (`src/overlay/host_unix.rs`, line 1238). The NFS rename carries no flags (`src/overlay/nfs/virtual_host.rs`, lines 325 to 357), so the NFS server cannot receive them. The default host rejects any flag with `EINVAL` (`src/overlay/mod.rs`, lines 157 to 170), and Windows uses that default. PR #316 measures `RENAME_EXCHANGE`: the native filesystem returns ok, and the overlay returns ok on fuse-sudo and fuse-host and unsupported on nfs-sudo (run 48477478709, jobs 148916500734, 148916500839 and 148916500678). The fuse-userns tier and the macOS client are not established. PR #316 does not measure `RENAME_NOREPLACE`, so its row stays not established on every tier.
5. Hard links. The Unix host returns `EXDEV` when the two directories belong to different exports (`src/overlay/host_unix.rs`, lines 1305 to 1308). A unit test asserts that for a link and for a rename (lines 1888 to 1935). NFS does the same (`src/overlay/nfs/virtual_host.rs`, lines 358 to 382). The kernel decides a link across the mount boundary itself, before the request reaches stoop. No test in the tree makes that link, so the tree does not settle that case. Windows returns the raw error 17 for a cross-export link, and refuses directory links (`src/overlay/host_windows.rs`, lines 1686 to 1703).
6. PID namespace. The Linux helper creates the namespace in `setup()` (`src/overlay/launch_linux.rs`, lines 411 to 415, called at line 559) for the three private tiers. `fuse-host` runs through `fusermount3` and `setsid` with no `unshare` (`src/overlay/launch_fuse_host.rs`, line 391). The macOS launcher calls `setsid` (`src/overlay/launch_unix.rs`, line 444) and no `unshare`. The Windows launcher has no namespace code.
7. Requests in flight. On this tree the FUSE server starts four worker threads that share one request queue (`src/overlay/fuse/server.rs`, line 16 and lines 274 to 315), so requests on one mount can run at once. The host table lock serialises part of their work: reads hold it through `pread` (`src/overlay/host_unix.rs`, lines 756 to 784), and listings hold it from line 871 to 897. An fsync copies the file handle under the lock and syncs outside it (lines 846 to 867). With more than one export, two exports on one mount can therefore overlap during an fsync. The default view has one export. [PR #315](https://github.com/jwaldrip/stoop/pull/315) replaces the worker threads with one transport thread per export, which handles each request before it reads the next (its `src/overlay/fuse/server.rs`, lines 148 to 149 and 281). The NFS frontend starts one thread per connection, and each connection serves its requests in order (`src/overlay/nfs/server.rs`, lines 168 to 199). Connections per mount are not established. Windows starts one thread per SMB client connection (`src/overlay/smb/server.rs`, lines 99 to 135), and host calls take mutexes (`src/overlay/host_windows.rs`, lines 611, 785, 843 to 844, 1080 and 1127). Per-call locking on Windows is not established.

The `._` companion names that macOS creates are kept private by the NFS frontend. They are not listed and not recorded (`src/overlay/nfs/virtual_host.rs`, lines 1 and 95). On the host-wide tier, see the Limits section.

## Hosted runners and containers

- `ubuntu-24.04` and `ubuntu-24.04-arm`. Run 48462986757, on pull request #301 at `367e76ed`, shows success on both architectures for six FUSE jobs of `.github/workflows/overlay-fuse.yml` at that commit: `fuse-userns` (the user namespace tier, after the AppArmor restriction is lifted), `fuse-sudo` (the private mount), `fuse-host` (the host mount), `descriptor` (descriptor handoff), `fuse-userns-fallback` (checks that the stock value is 1 and expects a fall-back to `fuse-sudo`) and `measurements` (release measurements). The measurements are not in this record.
- Forced tiers. Runs 48470613740 (`cli`) and 48470613896 (`Overlay conformance`) passed on both architectures for `fuse-sudo`, `nfs-sudo` and `fuse-host`. The source probe in run 48470613838 failed on all four of its rows. The record does not count that probe as a pass.
- Stock images restrict unprivileged user namespaces. Passwordless sudo covers the private `fuse-sudo` tier. The owner's runbook lifts the restriction for a sandbox without sudo before the sandbox starts, with `sudo -n sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`. The setting covers the whole runner VM and every process in the job. Without it, the command runs without a proof.
- Open fault, found 2026-12-10. In run 48462986832, the two sandbox jobs (`CI sandbox (ubuntu-24.04)` and `CI sandbox (ubuntu-24.04-arm)`) print the stock value (1) of the restriction and record a first set of workloads, and every recorded entry in that set exits 0. The job then prints the lifted value (0) and records a second set. In that second set, the cargo overlay recording and the npm ptrace recordings exit 0, but the npm overlay recording never finishes, and both jobs were cancelled at 04:40 UTC. The log does not print the tier that served either set. The owner says the sandbox runs only the rootless tier; this record does not check that. The cause of the npm stall is unknown. Success for every workload in such a sandbox is unproven.
- `ubuntu-slim`. Run 48462986832, job `Slim corpus (make)`: the overlay could not start, and the command ran without a proof. The owner's notes say the ptrace observer works on this runner. This record does not check that. After the flip, no observer remains on this runner, so commands run without a proof and stop skipping.
- Containers. The owner's container notes say FUSE needs `/dev/fuse`, and either user namespaces with a mountable `/proc` or root mount rights. A partly hidden `/proc` stops the rootless tier, and the launcher moves to the next tier (`src/overlay/launch_linux.rs`, from line 143).
- `windows-2025`. The probe's S1 to S7 cases passed in run 48472195532. `windows-2022` is below the build floor (see Windows).
- macOS runners are described in the macOS section above.

## Decisions

- 2026-12-09, Q1, performance. "No speed gate: flip on correctness, publish the numbers." The flip gate is correctness only.
- 2026-12-09, Q2, rollback. "As originally planned: flip and delete in the same release. Rolling back means pinning the previous release." No release lever sits between the flip and the deletion.
- 2026-12-09, Q3, hosted Linux. The delivery owner chose the tier order below and told Jason of it.
- 2026-12-10, Q4, listings. Jason said "listing files and reading files are different beats, I care about the reads, not the lists". He chose to keep listed directories as inputs, counting git-tracked names, on the condition "as long as you can prevent false negatives ... And zero config". He chose tracked names again after a case where a pull request adds a file that a tool finds by scanning a folder.
- 2026-12-10, Q5, opened files. A file the command opens counts whether or not git tracks it. Q7 supersedes this for files inside a git repository.
- 2026-12-10, Q6, tool directories. The repository is the only observed root. A toolchain updated in place at the same path is not noticed.
- 2026-12-10, Q7, untracked files. Asked while the macOS `.git` refusal in git repositories was open, Jason said: "I dont mind the fs reaching untracked files. I just dont want it to report on them for pass proof (if thats whats holding up running in a git repo)". He chose that a file git does not track never counts, even when the command opens and reads it. The consequence shown to him: a test step that reads build output from an earlier step is skipped when that output changed, unless it also reads the tracked sources.
- 2026-12-10, Q8, `.git`. Jason chose that `.git` never blocks a proof and never counts, even when the command reads it. The consequence shown to him: a commit-message check or a version stamp that reads history is recorded once and skipped on later commits.

The tier order is the delivery owner's design: `fuse-userns`, `fuse-sudo`, `nfs-sudo`, `fuse-host`. If release-build measurements show FUSE slower than NFS, `nfs-sudo` moves ahead of `fuse-sudo`.

## Requirements for the flip release

These are requirements. This commit does not have them. The release must:

- make the overlay the only observer: `auto` and `overlay` mean the same, and the tracers and runtime hooks are removed in the same release;
- run the command without a proof when the overlay cannot start, report the reasons (including on unsupported Windows builds), and never launch a command twice;
- record every proof once more after the change, accept `--allow-network` as a no-op, and state that probes name external state;
- make `stoop doctor` test the overlay: each Linux tier, the Network Volumes hint on macOS, and the Windows build;
- keep the removal notices for `STOOP_SHIMS`, `STOOP_MACOS_TRACE`, the Action's `dtrace` input and `stoop prune --shims`;
- publish the measured results, explain the loss of skips on `ubuntu-slim`, and tell users to pin the previous binary and Action to roll back.

The full sequence, deletion list, correctness gate and owner decisions are in [the flip plan](overlay-flip-plan.md).

## Known leftovers

`RootListing::Record` in `src/run.rs` survives from the removed unit mode. It has no caller outside a test, and the flip deletes it with the tracer-era code. The checkout root's listing is never an input.

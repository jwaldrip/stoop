# Overlay observer design

This record describes the overlay as it stands at commit `2d2d07e6266862dc223e841b7af569d3215ce744`, the head of the wave 3 integration branch when this record was written. Later commits on that branch change no file under `src/` or `tests/`. The released observer is still the syscall tracer: ptrace on Linux, and DTrace on macOS only when `STOOP_MACOS_TRACE=dtrace` is set. On this commit, `--observer overlay` selects the overlay. `auto` uses the tracer on Linux. On macOS, `auto` runs without a proof unless `STOOP_MACOS_TRACE=dtrace` is set (`observer_available` in `src/run.rs`, lines 6548 to 6550; `supported` in `src/trace/mod.rs`, lines 50 to 60). The default changes only in the release described in [the flip plan](overlay-flip-plan.md).

A claim that depends on an open pull request names that pull request. A requirement that the flip adds, and that this commit does not have, is marked as a requirement.

## The observed view

The overlay serves the checkout to the command through a filesystem mount. Each request the command makes reaches a `Host` implementation, which records it and writes through to the real checkout. Before a write, the host saves the path's prior state, so a failed or killed command leaves the checkout as the command left it. The protocol frontends (NFS on Unix, the FUSE server on Linux, SMB on Windows) turn client requests into `Host` calls and record nothing themselves (`src/overlay/mod.rs`, lines 108 to 113).

The checkout is the observed root. A runtime-hook home is a second root only while runtime shims are enabled (`overlay_view` in `src/run.rs`). Tool directories such as `~/.cargo` are outside the view (`ViewInput::roots` in `src/run.rs`).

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

On 2026-12-10 the semantic probe ran on Apple silicon and Intel hosted runners. Cases S1, S2, S6 and S7 passed on both. Cases S3, S4 and S5 were refused with `not recorded: it reads .git` on both, and each job reported `overall: FAIL` before it was cancelled. The probe is on the branch `probe/s3m2-macos`, not in this commit. This record does not identify the reader of `.git`, so recording in a git checkout on macOS is unproven.

### Windows

stoop serves the checkout through its built-in SMB server. The command runs from a mapped drive that corresponds to the checkout. The overlay needs Windows build 26100 or later (`src/overlay/launch_windows/runner.rs`, lines 43 to 50). Absolute paths in arguments or the environment can still name the original checkout, and the mapped drive does not cover them. [Issue #320](https://github.com/jwaldrip/stoop/issues/320) tracks this gap, and it blocks adding a Windows release target. `release.yml` has no Windows target, so no published release carries a Windows binary.

On 2026-12-10 the probe's S1 to S7 cases passed on windows-2025. windows-2022 is below the build floor.

### Launch failures

Before the command starts, a failed launch prints `stoop: not traced (<reason>); running without a proof`, and the command runs. Its exit status is returned (`src/run.rs`, line 5943). On Linux, the reason lists one entry for each tier attempted. A failure after the command has started cannot produce a proof.

On this commit, an explicit `--observer overlay` on a Windows build below 26100 exits with status 2 without running the command (`src/run.rs`, line 2929). The flip replaces that with the run-without-proof behavior.

Two open items keep this from being reliable: the rootless sandbox problem under [Hosted runners and containers](#hosted-runners-and-containers), and the launch checks in [PR #321](https://github.com/jwaldrip/stoop/pull/321), which hold checks and partial fixes and are not complete.

## Inputs

Each read the command makes through the view is an input.

- A file the command reads counts by content, whether git tracks it or not. A file the command reads and then changes binds its prior content to the proof, so the change can be replayed (`src/overlay/recorder.rs`, `change`, from line 139).
- A file whose attributes the command requests counts, and so does a plain read. A lookup that finds nothing also counts, so creating that name later makes the run repeat (`lookup_entry` in `src/overlay/host_unix.rs`, from line 1945).
- A directory listing records the directory. On Unix, it records the entries as well only when the listing returns attributes (`list` in `src/overlay/host_unix.rs`, line 870, and `lookup_entry`, line 1945). On Windows, it records each entry it returns, because the Windows host records every entry it looks up (`src/overlay/host_windows.rs`, lines 1220 to 1233 and 1723). FUSE listings return names only (`src/overlay/fuse/dispatch.rs`, line 240). NFS listings carry no attributes (`src/overlay/nfs/dispatch.rs`, line 56). SMB listings request attributes (`src/overlay/smb/files.rs`, line 810).
- The checkout root's listing is never an input for a whole-command proof. The production path passes `RootListing::Drop` (`src/run.rs`, lines 7561 and 7858).
- A change only to a file's modification time does not make the run repeat. A content change does.
- Environment variables follow the existing relevance rule (`src/env_relevance.rs`). The GitHub Actions event payload is not yet an input: how `GITHUB_EVENT_PATH` counts is part of the pending input work below.

Pending input work. The owner decided that a names-only listing inside a git repository counts the names git tracks in that directory, after ignore rules. Untracked and generated names do not count until git tracks them. Outside a git repository, and inside a nested repository, every listed name counts. This commit still records every name the host returns. [PR #323](https://github.com/jwaldrip/stoop/pull/323) holds checks and partial fixes for this policy and is not complete.

## Limits

- Not tracked: network traffic, the clock and randomness. A step that depends on the network can be recorded and skipped. Name the external state with `--probe CMD` (`src/main.rs`, line 130). `--allow-network` is still accepted. The flip makes it a no-op.
- Not tracked: reads outside the checkout, including tool directories such as `~/.cargo`, `~/.npm`, `~/.rustup` and `RUNNER_TOOL_CACHE`. A toolchain updated in place at the same path is not noticed. On Windows, absolute paths that bypass the mapped drive are not seen.
- A change that another process makes during the run is compared with what the command read when the run ends. A difference refuses the proof. A change reverted before the run ends leaves no trace.
- Not tracked: permission bits other than the execute bit, owners, timestamps, free space, filesystem type, the absolute checkout path, and relationships between hard-linked inodes. The content ID records whether any execute bit is set (`src/input.rs`, lines 107 and 208). The owner accepted the rest as review risks.
- On `fuse-host`, another process of the same user can reach the mount, and its reads are attributed to the run.

## Recording refusals

In each case below the command still runs, and no proof is recorded.

- A command that touches `.git`, by reading it or by writing under it, is not recorded; the message is `it reads .git` in both cases, because a write looks `.git` up first (`src/run.rs`, lines 7976 to 7982). [PR #314](https://github.com/jwaldrip/stoop/pull/314) pins the write case, and its test is not in this commit. The message suggests adding `.git` to `.stoopignore` when that read cannot change the result (`src/run.rs`, line 8066).
- A change to a GitHub Actions file command. The files are `GITHUB_OUTPUT`, `GITHUB_ENV`, `GITHUB_PATH`, `GITHUB_STATE` and `GITHUB_STEP_SUMMARY`. A changed file gives `it wrote a GitHub Actions file command`. A file that cannot be read, is not a regular file, or is larger than 16 MiB gives `cannot verify GitHub Actions file command <NAME>` (`src/gha/file_commands.rs`, from line 5; `src/run.rs`, line 7029).
- A file whose content changed while its size and modification second stayed equal, when an earlier proof recorded its content (`src/run.rs`, lines 6336 and 7456).
- A repository path, or a symlink target, with bytes that are invalid UTF-8 (`src/run.rs`, lines 7887 to 8055).
- A write to `.stoopignore` (`build_outputs` in `src/run.rs`, from line 7675).
- A recorder limit: 2^20 paths (`src/overlay/recorder.rs`, line 10), or a listing with more names than the trace accepts. The message names the limit.
- Other evidence failures, such as a failed probe or a failed teardown, also prevent a proof (`launch_overlay` in `src/run.rs`; `src/run.rs`, line 5993).

Not in this commit: a file replaced while the command holds it open and then reads it; a writable or directory descriptor inherited from the parent; on macOS, a process started by the command that is still alive when the command exits. The owner's plan places these in wave 3.

## Filesystem differences

- A Unix socket outside the checkout is reached by its host path, and the proof does not record that connection. The owner's runs found Unix sockets across the mount edge unavailable.
- `O_TMPFILE` is not implemented by the overlay frontends. No code under `src/overlay` refers to it.
- `RENAME_EXCHANGE` is not available on the NFS tier, because NFS renames carry no flags (`src/overlay/nfs/virtual_host.rs`, line 325). The Unix host accepts rename flags (`src/overlay/host_unix.rs`, line 1136).
- A hard link across the checkout boundary fails with `EXDEV` (`src/overlay/host_unix.rs`, line 1308). Tools that fall back to copying still work.
- On Linux, the private tiers run the command in its own PID namespace.
- Several Unix host operations take one table mutex (`self.table.lock()`) in `src/overlay/host_unix.rs`. A read holds it through its `pread` (lines 756 to 784), and a listing holds it from line 871 to line 897. An fsync takes it only to clone the file handle (line 846). A slow read or listing therefore delays the other operations on that host that need the mutex. The owner's record describes this as one request at a time under [PR #315](https://github.com/jwaldrip/stoop/pull/315).
- The NFS frontend keeps `._` companion files private (`src/overlay/nfs/virtual_host.rs`, lines 1 and 95). They are not listed and not recorded.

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
- 2026-12-10, Q5, opened files. A file the command opens counts whether or not git tracks it.
- 2026-12-10, Q6, tool directories. The repository is the only observed root. A toolchain updated in place at the same path is not noticed.

The tier order is the delivery owner's design: `fuse-userns`, `fuse-sudo`, `nfs-sudo`, `fuse-host`. If release-build measurements show FUSE slower than NFS, `nfs-sudo` moves ahead of `fuse-sudo`.

## Requirements for the flip release

These are requirements. This commit does not have them. The release must:

- make the overlay the only observer: `auto` and `overlay` mean the same, and the tracers and shims are removed in the same release;
- run the command without a proof when the overlay cannot start, report the reasons (including on unsupported Windows builds), and never launch a command twice;
- record every proof once more after the change, accept `--allow-network` as a no-op, and state that probes name external state;
- make `stoop doctor` test the overlay: each Linux tier, the Network Volumes hint on macOS, and the Windows build;
- keep the removal notices for `STOOP_SHIMS`, `STOOP_MACOS_TRACE`, the Action's `dtrace` input and `stoop prune --shims`;
- publish the measured results, explain the loss of skips on `ubuntu-slim`, and tell users to pin the previous binary and Action to roll back.

The full sequence, deletion list, correctness gate and owner decisions are in [the flip plan](overlay-flip-plan.md).

## Known leftovers

`RootListing::Record` in `src/run.rs` survives from the removed unit mode. It has no caller outside a test, and the flip deletes it with the tracer-era code. The checkout root's listing is never an input.

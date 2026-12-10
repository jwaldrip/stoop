# Overlay observer design

This record describes the overlay on the wave 3 integration base, commit `2d2d07e6266862dc223e841b7af569d3215ce744`, and identifies changes still pending in [wave 3](https://github.com/jwaldrip/stoop/pull/326). The released observer is still the syscall tracer; `--observer overlay` selects the overlay in the development tree. The default changes only in the release described in [the flip plan](overlay-flip-plan.md).

## The observed view

The overlay serves the checkout to the command through a filesystem mount and records the operations it receives. It replaces syscall tracing as the planned observer. The server writes changes through to the real checkout, including changes made by a failed command. Before a change it captures the prior state needed for the proof. The `Host` implementation records requests; the protocol frontends do not record independently.

The proof covers accesses through the served view. The overlay observes reads but does not prevent a command from reading other paths. The checkout is the observed root. If runtime shims are enabled before their planned removal, their home can also be an observed root. Tool directories are otherwise outside the view.

## Serving the checkout

### Linux

The launcher tries these tiers in order. A tier must mount every observed root before the command starts. If setup fails before the command starts and cleanup succeeds, it tries the next tier. It does not retry an already started command.

| Tier | Requirements and scope |
| --- | --- |
| `fuse-userns` | Rootless FUSE and permitted user, mount and PID namespaces. The mount is private to the run. |
| `fuse-sudo` | `/dev/fuse` and root mount rights, normally through passwordless `sudo -n`. The mount and PID namespaces are private to the run. |
| `nfs-sudo` | Root mount rights, normally through passwordless `sudo -n`, and a working loopback NFS mount. The mount and PID namespaces are private to the run. |
| `fuse-host` | `/dev/fuse` and `fusermount3`. This rootless mount is visible on the host and is the last resort. |

`STOOP_OVERLAY_TIERS` is a diagnostic knob. Set it to a comma-separated list to restrict and order the attempts. For example, `STOOP_OVERLAY_TIERS=fuse-userns` tries only that tier. `STOOP_DEBUG` reports tier and frontend choices.

### macOS

stoop serves the checkout over NFS through a local Unix socket and mounts it with `mount_nfs`. A separate guard supervises the command and mount cleanup. If the mount is refused, Network Volumes privacy permission is one possible cause.

On 2026-12-10 the overlay proof passed on Apple silicon and Intel hosted runners with fixtures outside git repositories. In a git checkout, the semantics suite was refused with `it reads .git` even though the commands did not read `.git`. The cause is under investigation; working recording in a git checkout is unproven.

### Windows

stoop runs a built-in SMB server and starts the command from a mapped drive corresponding to the checkout. Build 26100 or later is required. Absolute paths in arguments or the environment can still refer to the original checkout and bypass the mapped drive. [Issue #320](https://github.com/jwaldrip/stoop/issues/320) tracks that gap and blocks a Windows release. There is no released Windows build of stoop.

### Launch failures

For an overlay launch failure before the command starts, the current launch path normally reports `stoop: not traced (<reason>); running without a proof`, runs the command without recording and returns its status. Linux reports a reason for each attempted tier. If observation or teardown fails after a command starts, the run cannot produce a proof.

There is a current Windows exception: explicitly selecting the overlay on a build below 26100 exits 2 without running the command. The flip must remove that exception. A rootless Linux hang is also open, as described under runners; reliable fallback for every failed launch is not yet proven. [PR #321](https://github.com/jwaldrip/stoop/pull/321) adds launch checks and partial fixes; [wave 3](https://github.com/jwaldrip/stoop/pull/326) must carry the completed fix.

## Inputs

- A file read through the checkout view counts by content, whether git tracks it or not. A file read before the command changes it binds the prior content to the proof when the output differs.
- An attribute lookup also makes a path an input. A directory listing that returns attributes can do the same for its entries. Windows directory enumeration returns attributes; on Unix it depends on the client and tool. BSD `ls` can request them; GNU `ls -1` requests names only.
- A name looked up and found absent is an input. Creating it can make the command run again.
- The checkout root's listing is never an input.
- A change only to a file's modification time does not make a whole-command proof rerun. Content changes still matter.
- Environment variables follow the existing relevance rule. The intended handling of the GitHub Actions event payload, when `GITHUB_EVENT_PATH` is relevant, is part of the pending input work below.

The owner decided that a names-only listing inside a git repository counts the names in the git index, subject to ignore rules. Untracked and generated names do not count in that listing until added to git. This does not exclude an untracked file that the command actually reads or whose attributes it receives. Outside a git repository and inside a nested repository, the decision keeps all listed names. [PR #323](https://github.com/jwaldrip/stoop/pull/323) contains checks and partial fixes for the input work; its completion and inclusion in [wave 3](https://github.com/jwaldrip/stoop/pull/326) are pending. Until then the current recorder stores the names returned by the host, not this git-index policy.

## Limits

The overlay does not track network traffic, the clock or randomness. A network-dependent step can be recorded and skipped even if the remote state changes. Use a probe to name external state that must remain unchanged. The released tracer's network policy differs; the flip plan covers the upgrade.

The overlay does not track reads outside the checkout, including tool directories such as `~/.cargo`, `~/.npm`, `~/.rustup` and `RUNNER_TOOL_CACHE`. Updating a toolchain in place at the same path is not noticed. The shim-home exception above applies while shims exist. On Windows, native absolute paths can also bypass the mapped checkout view.

A change made from outside the run while it is in progress is outside the proof's claim. The proof does not track general file permissions, owners or timestamps, free space, filesystem type, the absolute checkout path, or relationships between hard-linked inodes. On Unix, a file content ID does distinguish whether any executable bit is set. On `fuse-host`, another process of the same user can access the host-visible mount, and its reads are attributed to the run.

If a previously recorded input has different content but the same size and modification second, stoop refuses to record rather than trust a cache that may still hold the old content.

## Recording refusals

The command can run without a proof when:

- It reads or writes `.git`. If a `.git` read cannot affect the result, `.stoopignore` can exclude it. The macOS false refusal above is still open.
- It changes a GitHub Actions file command, such as `GITHUB_OUTPUT`, or stoop cannot verify that file. A changed file reports `not recorded: it wrote a GitHub Actions file command`.
- A file is replaced while the command holds it open and is subsequently read, or the command inherits a writable or directory descriptor. These checks remain pending in [launch PR #321](https://github.com/jwaldrip/stoop/pull/321) and [wave 3](https://github.com/jwaldrip/stoop/pull/326).
- On macOS, a process started by the command remains alive after the command exits. This check remains pending in [launch PR #321](https://github.com/jwaldrip/stoop/pull/321) and [wave 3](https://github.com/jwaldrip/stoop/pull/326).
- The path or directory-listing limit is exceeded. The refusal names the limit.

Other evidence failures, including a failed probe or unsuccessful teardown, can also prevent recording.

## Filesystem differences

Unix sockets across the mount boundary, `O_TMPFILE`, and `RENAME_EXCHANGE` on the NFS tier are unavailable. A hard link across the checkout boundary fails with a cross-device error; tools that handle that error can copy instead. The Linux private tiers place the command in a separate PID namespace.

[PR #315](https://github.com/jwaldrip/stoop/pull/315) makes each mount handle one request at a time. A host operation waiting on `fsync` or on hashing prior content holds later requests on that mount. macOS-only handling of `._` companion names is pending in [wave 3](https://github.com/jwaldrip/stoop/pull/326).

## Hosted runners and containers

On GitHub's `ubuntu-24.04` and `ubuntu-24.04-arm` runners, the FUSE tiers passed their individual overlay proofs. Stock runners restrict unprivileged user namespaces; passwordless sudo allows the private `fuse-sudo` tier. A sandbox without sudo can use `fuse-userns` only after this is run outside the sandbox:

```sh
sudo -n sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
```

This disables that AppArmor restriction for the entire runner VM and all processes in the job. Without it, the rootless tier cannot start on those images. On 2026-12-10, with the restriction lifted, an npm recording run hung inside a sandbox without sudo on both architectures while a cargo build recorded normally. The cause is unknown and a rerun is in progress; success for every workload in that sandbox is unproven.

On `ubuntu-slim`, the overlay could not start: `/dev/fuse` was absent and namespace creation was refused even with sudo. The existing ptrace observer works there. The flip removes those tracer-backed skips, so slim jobs will run without an overlay proof when no tier starts.

In containers, FUSE needs `/dev/fuse` and either user namespaces with a mountable `/proc`, or root mount rights. A partially hidden `/proc` can prevent the rootless tier from starting, causing the launcher to try another tier.

`windows-2025` passed the overlay CI proof. `windows-2022` is below the required build; the current explicit-overlay exception above applies. The macOS runner results and open git-checkout fault are described above. Performance measurements are to be generated from the release gate in `docs/overlay-measurements.md`; they are not yet published.

## Decisions

On 2026-12-09 Jason chose correctness, rather than a speed threshold, as the flip gate: "No speed gate: flip on correctness, publish the numbers." He also chose one release for the flip and deletions: "As originally planned: flip and delete in the same release. Rolling back means pinning the previous release."

On 2026-12-10 he distinguished listings from reads: "listing files and reading files are different beats, I care about the reads, not the lists". He chose to retain names-only listing inputs using git-tracked names, with the condition "as long as you can prevent false negatives ... And zero config". He reaffirmed that decision after the case of a newly added, scanned file was presented. He chose to count opened files whether or not git tracks them and to stop observing tool directories outside the checkout.

The delivery owner chose the Linux tier order above: private rootless FUSE first, private sudo FUSE next, private sudo NFS next, and host-wide FUSE last. The tracked-names rule and the event-payload handling remain pending as noted under Inputs.

## Requirements for the flip release

The flip and deletion work is planned, not the behavior of the released binary. The release must:

- Make the overlay the default, make `--observer auto` and `--observer overlay` equivalent, and remove the old tracer selections and runtime shims in the same release.
- If an overlay cannot start before a command begins, run the command without a proof and return its exit status, including on unsupported Windows builds. It must report the reasons rather than hang or retry a started command.
- Record new proofs once after the change. Accept `--allow-network` without changing overlay behavior and explain that probes are needed for external state.
- Make `stoop doctor` test the overlay. Report each Linux tier, give a Network Volumes permission hint when applicable on macOS, and report the Windows build.
- Retain removal notices for `STOOP_SHIMS`, `STOOP_MACOS_TRACE`, the Action's `dtrace` input and `stoop prune --shims` as specified in the flip plan.
- Publish the measured results, explain the loss of skips on `ubuntu-slim`, and tell users to pin the previous binary and Action releases to roll back.

The full sequencing, deletion list, proof gate and decisions are in [the flip plan](overlay-flip-plan.md).

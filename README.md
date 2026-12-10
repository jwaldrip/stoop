<p align="center">
  <img alt="stoop" src="assets/stoop-logo-on-light.svg#gh-light-mode-only" width="300">
  <img alt="stoop" src="assets/stoop-logo-on-dark.svg#gh-dark-mode-only" width="300">
</p>

<h3 align="center">Run only what matters.</h3>

<p align="center">
  Wrap a command. <b>stoop</b> observes the tracked files it reads and skips it when its proof still matches.<br>
  No input lists to write, and none to keep current.
</p>

<p align="center">
  <a href="https://stoop.build/">Website</a> &middot;
  <a href="https://stoop.build/docs/getting-started.html">Field guide</a> &middot;
  <a href="https://stoop.build/docs/ci.html">CI recipes</a> &middot;
  <a href="https://stoop.build/docs/cli.html">CLI reference</a>
</p>

<p align="center">
  <a href="https://github.com/jwaldrip/stoop/actions/workflows/ci.yml"><img src="https://github.com/jwaldrip/stoop/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/overlay-Linux%20%7C%20macOS%20%7C%20Windows%20source-4b5868" alt="Overlay: Linux, macOS and Windows source builds">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-4b5868" alt="MIT license"></a>
</p>

<p align="center">
  <img src="assets/readme-hero-light.jpg#gh-light-mode-only" alt="A murmuration of thousands of starlings over a frosted marsh, and one peregrine diving at a single bird at its edge." width="100%">
  <img src="assets/readme-hero-dark.jpg#gh-dark-mode-only" alt="A murmuration of thousands of starlings over a frosted marsh, and one peregrine diving at a single bird at its edge." width="100%">
</p>

## Most of a pipeline has nothing new to say

CI reruns every step on every push. Most of those steps read the same files they read last time and reach the same answer. When agents push all day, that waste compounds.

A stoop is a peregrine's hunting dive: it folds in, ignores the rest of the sky, and drops on the one thing that matters. **stoop** does that for CI. It picks out the step whose inputs moved and skips the rest.

<p align="center">
  <img src="assets/demo-terminal-light.png#gh-light-mode-only" alt="Terminal: stoop runs cargo build and records 668 inputs, skips the same build in 289 ms, then explains that an edit to src/ignore.rs means the build would run." width="760">
  <img src="assets/demo-terminal-dark.png#gh-dark-mode-only" alt="Terminal: stoop runs cargo build and records 668 inputs, skips the same build in 289 ms, then explains that an edit to src/ignore.rs means the build would run." width="760">
</p>

<p align="center"><sub>Captured from the earlier observer, not the overlay: a fresh clone of stoop building itself, Linux arm64 in a throwaway container, stoop at <code>c9082e1</code>. Only cargo's progress lines are cut.</sub></p>

## How it works

1. Watch: stoop serves the repository through a filesystem overlay and observes the command's requests through that mount.
2. Record: A passing run can record the contents of tracked files, absent names, directory listings, relevant environment, and outputs inside the repository.
3. Compare: Next time stoop checks those inputs, the effective ignore rules, outputs, and any probe results. If they match, the command is skipped.
4. When unsure, run: A missing proof or an unavailable overlay makes the command run. Unsafe observations prevent a proof from being recorded.

In a Git repository only tracked files count. A file Git does not track never counts, even when the command reads it, and nothing under a directory that holds no tracked file counts, such as `node_modules`, `dist` or `target`. A tracked file counts by content when the command opens it, and also when the command gets its attributes through a stat or an attribute-bearing listing. A name the command looked for and did not find counts, compared against Git, so adding the file to Git makes the command run again. A names-only directory listing counts the tracked names in that directory, except at the repository root, whose listing never counts. Outside Git, and inside a nested repository or submodule, every file and name counts.

The overlay does not observe files outside the repository, network activity, the clock, or randomness. Files Git does not track are served through the mount, but they never count. A toolchain updated in place outside the repository is not detected.

By default, the proof key includes the command and its working directory relative to the repository root. The root is the nearest ancestor containing a `.git` directory or file, so a nested repository uses its own root. Without `.git`, the working directory is the root. `--root DIR` chooses a root explicitly. Paths inside it are stored relative to it, so a proof stored with the checkout can move with it.

Proofs live in `<root>/.stoop` unless `--store DIR` or `STOOP_STORE` chooses another store. An external store includes the Git origin URL in automatic keys, keeping different repositories apart while allowing checkouts of the same origin to share proofs. Without an origin, stoop uses the root's absolute path, so moving that root gives it a cold cache in an external store. Explicit `--key` names remain unchanged, but a proof still has to match the working directory and repository scope.

Proofs are specific to their operating system, architecture, overlay version and observed view. A Linux x86-64 proof cannot skip a Linux arm64 command, even in a shared store. `stoop ls` shows each proof's platform and the newest proof's recorded run time, or `took ?` when unknown.

Up to 8 proofs are kept per key, so steps that leave no output in the repository (tests, lint, type checks) can also skip after a revert.

Failed recording runs normally retain prior proofs. A failed forced run with a matching proof drops the key's local proofs; `STOOP_DROP_ON_FAILURE=1` extends this to other failed recording runs, including a plain fallback after a timed-out lookup, whose cleanup uses a bounded lock wait. If cleanup cannot remove a proof, stoop reports that it marked the key refused; `stoop forget KEY` clears the refusal in the same store. If the marker cannot be written either, stoop warns that an old proof may still be used. Copies on a sync remote, if any, are not invalidated. The action sets the switch for record-role jobs using the binary in on or shadow mode.

## Upgrading to the overlay

Only files Git tracks count from this release on. In v0.7.0 a file the command opened counted whether Git tracked it or not, so a step that reads only installed dependencies or build output is no longer run again when those change. Add `--probe` for the lockfile or the output that step depends on, for example `--probe 'git hash-object package-lock.json'`.

A step that reads `.git` used to be refused a proof, so it ran every time. It is now recorded and skipped, so add a `--probe` such as `--probe 'git rev-parse HEAD'` when its result depends on history. A step that depends on the network used to be refused a proof unless `--allow-network` was given. It is now recorded and skipped unless a `--probe` names the external state. `--allow-network` is accepted and has no effect.

This release also removes ptrace and DTrace tracing. Existing proofs go cold; the next eligible passing run records them again.

On `ubuntu-slim`, the overlay cannot start, so commands run without proofs even where the earlier tracer could skip them. To go back, pin both the binary and the Action to the previous release.

Runtime shims are removed. Setting `STOOP_SHIMS` prints a removal notice, and `stoop prune --shims` exits 2 with a removal message. `STOOP_MACOS_TRACE` and the Action's `dtrace` input are ignored with a notice.

## One step in GitHub Actions

After checkout, add the action and use `stoop sh` as the job's shell. The `run:` lines stay plain:

```yaml
jobs:
  test:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
    defaults:
      run:
        shell: stoop sh {0}
    steps:
      - uses: actions/checkout@v4
      - uses: jwaldrip/stoop@v0.6.1
        with:
          scope: test
      - run: cargo test
```

For supply-chain hardening, you may pin the commit SHA behind the release tag instead.

The action installs stoop and manages the job's cache. The first default-branch push, schedule, or workflow-dispatch attempt uses the record role; pull requests and re-runs check existing proofs and run misses without recording. Grant the recording job `id-token: write` to attest a store that pull requests can verify. Without an attestation, check jobs run cold. The action hashes the scoped store before attesting it and verifies restored stores before check jobs use them.

See [CI recipes](https://stoop.build/docs/ci.html) for trust limits, shadow mode and other providers.

## Restore selected outputs

Since 0.4.0, `--restore PATH` captures a declared output created by a successful observed run. The path must be inside the repository and absent before the run. A matching skip restores it when all declared roots are absent; a partly present or different root makes the command run.

```sh
stoop run --restore dist -- npm run build
stoop prune --outputs
```

Output pruning removes unreferenced manifests and objects after a one-hour grace period by default. Captured bytes are plaintext in the output store and any shared cache. See the [restore limits](https://stoop.build/docs/cli.html#opt-restore).

## Experimental job planning

`stoop plan` can evaluate recorded job proofs before other runners start. **Do not enable plan-skips in workflow gates yet.** At recording, stoop compares each downloaded action tree with the runner's copy and follows nested composite refs. At planning, it resolves refs and downloads the trees again; a moved ref, changed content, or failed verification makes the job run. `STOOP_STRICT_ACTIONS=1` also makes floating remote refs unplannable.

The action check is a snapshot. It covers committed files, including committed `node_modules`, but not dependencies installed or modified later, the runner's tool cache, preinstalled actions, or tools downloaded by actions. Reusable-workflow jobs remain unplannable.

The planner requires a record addressed to the planned job and attested by the same top-level workflow on the protected default branch, with the same repository and owner IDs. The whole eligible workflow is the trust domain, not an individual job: any code with OIDC request credentials can attest records for another job in that workflow. Publishing jobs need `id-token: write` and access to the shared git proof store. The planner fails wide when it cannot establish a match and rejects records whose signing key is no longer published.

When publishing, stoop warns if a token reports an unprotected or non-branch ref, an untrusted event, a branch different from this run's default, or an unknown default. A later default-branch change can alter the branch decision; planner annotations identify refused records whose inputs matched and note that later checks were not evaluated. A job without `id-token: write` publishes without an attestation warning; if its record's inputs match, the planner annotates the missing attestation.

Use single-use recording runners with clean state and no untrusted caches or other imported state, or a persistent pool kept apart from untrusted jobs. Keep the pool's workspaces, runner home, tools, caches, `.stoop`, git config, and startup environment separate too. A clean planner cannot repair a record made on a compromised runner, and its platform checks do not authenticate which machine ran the job. See [runner trust limits](https://stoop.build/docs/blind-spots.html#actions).

The plan job must be in the top-level workflow. Set `STOOP_JOB_WORKFLOW_REF: ${{ job.workflow_ref }}` on the plan step; the planner refuses a missing or mismatched value in Actions. Container image `ENV` must not set `STOOP_*` controls, and neutral setup must not change them through `GITHUB_ENV`. These are assumptions, not checks. Jobs with nonempty `container.options` are unplannable.

Jobs using the stoop action are unplannable, even if listed in `STOOP_ALLOW_USES`. Its cache-backed step proofs and the planner's git-synced job records are separate paths.

Set `STOOP_ALLOW_USES` in workflow or job environment to a comma- or newline-separated list of exact `owner/repo` or `owner/repo@ref` actions. This asserts that each listed action is side-effect free; the workflow author is responsible for that assertion. Refs are still resolved and checked, and `STOOP_STRICT_ACTIONS` still applies. The `--allow-uses` flag is for local dry runs only. Supply `STOOP_ENV_SALT` to the plan job and recorded jobs alike when using salted proofs.

| Input | Plan-time handling |
|---|---|
| Tracked files | Compared against the selected git tree and earlier recorded step outputs |
| State before a recorded write | Compared before applying its outputs; unknown prior state makes the job run |
| Files outside the repository and most runner environment | Assumed under the job definition and maximum age, not checked on the plan runner |
| GitHub event payload and known GitHub variables | Compared with the plan job's values |
| Probe or unknown setup | The job runs |

The default maximum age is seven days; `stoop plan --max-age` can set a shorter, positive ceiling. A trusted full run should re-prove jobs regularly. The planner does not restore outputs or run probes. A step recorded with `--restore` is unplannable.

JSON output has schema `stoop.plan/1`: top-level `workflow`, `path`, `rev`, `plan_job`, `full`, `skip` and `jobs`. Each job has `id`, `gated`, `decision`, `code`, `detail` and `legs`. Each leg includes its key, decision, record, checked counts, assumed input counts and the first mismatch when available. In GitHub format, `skip` is a comma-delimited output such as `,test,`; the full JSON is also emitted when it fits the output limit.

## Install

```sh
curl -fsSL https://stoop.build/install.sh | sh
```

Without a pinned version, the installer finds the latest GitHub release. It places the binary in `~/.local/bin`. Set `STOOP_INSTALL_DIR` to another user-owned directory or `STOOP_VERSION=v0.1.0` to pin a release. Run the saved script with `--help`, `--dry-run`, or `--uninstall` for more options. `STOOP_RELEASE_BASE` is only for a local loopback test server.

The SHA-256 check detects corruption and a tampered mirror, but a compromised release could replace both the archive and its checksum. When `gh` is installed, the installer verifies GitHub build provenance; otherwise it reports that the check was skipped. Provenance identifies the build, not whether its source is safe. `curl | sh` trusts the domain and TLS to deliver the installer.

Linux tries four mount tiers in order: `fuse-userns`, `fuse-sudo`, `nfs-sudo`, then `fuse-host`. The first three use private namespaces; the last is visible host-wide. `STOOP_OVERLAY_TIERS` selects or reorders tiers for diagnosis.

macOS uses a loopback NFS mount. If `mount_nfs` is refused, check the Network Volumes privacy permission. Recording in a Git checkout on macOS is under investigation.

Windows source builds use a built-in SMB server and need build 26100 or later. There is no Windows release binary yet; [issue #320](https://github.com/jwaldrip/stoop/issues/320) tracks native paths that can bypass the mapped drive. On an older build, or when no mount starts, the command runs without a proof and returns its own exit status. Run `stoop doctor` to check the host.

There is no Windows installer yet: build it with `cargo build --release`. On Windows, `stoop mcp`, `stoop plan` and `--status-fd` are not available, and `stoop sh` needs Git for Windows' `bash` on `PATH`: it skips the WSL launcher in System32 when it finds another `bash.exe` on an absolute `PATH` entry, and uses the bare name otherwise, which Windows can resolve to that launcher.

### Wrapper status protocol

On Unix, `stoop run --status-fd N -- command ...` writes JSON lines to an inherited writable descriptor numbered 3 or higher. Use a private pipe inaccessible to the command, drain it concurrently, and preserve the complete stream through EOF. Close all aliases visible to the child. Close-on-exec prevents direct inheritance, but does not protect a reachable file or another process's descriptor from same-user access. Windows does not support this option.

`{"event":"launched"}` precedes an attempt to start the command; it can also precede a failed spawn. A final `event: "result"` object contains `decision` (`ran`, `skipped`, `refused`, or `error`), `how`, `key`, `traced`, `exit`, and `started`. A restore can add `restored` with `entries` and `bytes`. `started` means the launch event was written, not that spawn succeeded. A command exiting 2 reports `exit: 2` and `started: true`. Exit status semantics are unchanged. `how` is recorded, unrecorded, failed, untraced, units, skipped, or refused. The key can be empty or null when no proof was selected. The `traced` field reflects the recording disposition and can misclassify unrecorded plain runs and diagnostics.

After stoop exits and the complete, intact stream has been read, a wrapper may retry only on a trusted `result` with `decision: "refused"` and `retry_safe: true`, with no launch event. Empty, malformed, truncated, or inaccessible streams are unknown and never authorize a retry. A launch without a result is also unknown, including when panic recovery replaces stoop with the command and exits normally. A skipped result is success and must not be rerun. The retry guarantee concerns the wrapped command and output restoration; helpers and metrics can have side effects.

| Path | Status and command |
|---|---|
| Unknown option, invalid `STOOP_PASS_ENV`, or refused descriptor | No line; command not started |
| Invalid hook syntax detected during preflight | Refused result with `retry_safe: true`; command not started |
| Other hook refusal, invalid restore or store route | Error result; no automatic retry |
| Unusable proof store | May run without recording; launch event before command |
| Expanded or ambiguous hook shapes | Runs the recovered full form or the typed argv; launch event before command |
| `STOOP_OFF`, or an overlay that cannot start | Launch event before command, then result |
| Stoop killed or crashes after launch | Launch event remains; result may be absent, so outcome is unknown |
| Valid proof skip | Skipped result, no launch event; do not rerun |

Probes and other helpers can run before the command and may have side effects. Hook transformations can change the correct plain argv and environment. No `--status-file` option is provided: a caller-visible file is not a trustworthy retry channel.


The CI ledger, `stoop summary`, and `stoop prune --local` are not available on Windows. A Windows shell runs normally without publishing job records. Ledger rows are advisory because any process running as the same user can edit them. On macOS, extended ACLs inherited from the parent directory can widen read access despite private mode bits. Local pruning keeps locked keys and unrecognized files; the store can remain above its size limit when those files cannot be safely removed.

A job record covers the declared workflow steps; an undeclared shell queued behind the final publication or started afterwards is outside that record, like an unwrapped step. If stoop is killed during the final push, its Git child can still publish after the journal lock is released; job records are advisory for processes outside the normal step flow, and the planner re-verifies each recorded step's proof digest before using a record.

Prune opens each directory relative to a pinned parent without following links and unlinks only recognized proof and stats names relative to pinned directories. Under a concurrent same-user rename of an already pinned directory, prune can create its own lock directory, a key-lock file or its exclusive temp file inside the moved directory, in addition to deleting a recognized proof or stats file there. Substituted links cannot redirect an operation into another inode.

Prune keeps proof files it cannot parse at the current format version and retains unsupported or mismatched stats sidecars; their bytes count toward the size limit.

Journal locking coordinates cooperating shells and validates the lock and job-state directory at acquisition; a process running as the runner user that replaces either during a push is outside that contract. Prune treats bind mounts and other mounts with the store's device number as part of the store, so administrator-supplied mounts form its boundary.

Helpers started while the journal is locked receive `STOOP_OFF=1`; a hook that clears it can still reenter the journal and deadlock.

On Windows Git Bash, the Action's fallback reports exit 1 when a nonzero native status would otherwise be truncated to 0.

```sh
stoop run -- cargo test        # skip or run
stoop explain -- cargo test    # say what would run and why (exit 1 if it would run)
stoop ls                       # list proofs
```


## Legacy changed placeholders

Existing commands can still use a quoted placeholder:

```sh
stoop run -- npx jest '{changed:*.test.ts}'
```

On a miss, stoop removes the placeholder and its owning option before running the full command. The environment spelling `'$STOOP_CHANGED'` is also accepted. An unchanged command can skip through its whole-command proof. Legacy `.stoop.toml` unit settings produce a warning; option arity declarations still guide placeholder removal. Use `--literal` to pass a placeholder as ordinary text.

## Inputs and blind spots

| Counts as an input | How |
|---|---|
| Tracked files the command opens or inspects | Count by content when opened, and by attributes when a stat or an attribute-bearing listing returns them. Untracked files never count |
| Absent names and directory listings | A missing name counts; a names-only listing counts tracked names, except at the repository root |
| The environment | Names count when named by the command or a qualifying input, or on the implicit runtime list. Runner names count from tracked input files in ordinary runs. `--env NAME` forces a name; `--ignore-env NAME` exempts it unless forced |
| External state you can check | `--probe CMD`: its output must match for a skip |
| What the run wrote in the repository | Must still be in place for a skip, unless named with `--restore` and absent; throwaway output goes in `.stoopignore` |

Another process can change the repository during a run without that change being observed. If a file's contents change while its size and whole-second modification time stay the same, stoop refuses to record the run. [Read the limits](https://stoop.build/docs/blind-spots.html#mid-run-edits).

Environment relevance is a heuristic, not complete observation of `getenv`. Unnamed variables can be ignored, including runner variables named only by tools outside the repository. Dynamically assembled, encoded or compressed names can be missed, leaving stale output on a skip. Use `--env NAME` for such dependencies or `STOOP_ENV_COUNT_ALL=1` to restore the earlier default for unnamed non-runner names. `STOOP_ENV_SCAN_ALL` is accepted but does nothing. An incomplete applicable input scan counts conservatively. Recognized environment dumps keep their earlier full-environment handling. Writes to inherited GitHub Actions file-command paths refuse recording.

Changed-unit hooks conservatively count their inherited environment, including runner variables. An explicit `--ignore-env` remains an exemption chosen by the caller.


Decision diagnostics print changed paths by default. Paths can contain sensitive data. Set `STOOP_REDACT_PATHS=1` to show input and output categories without their paths. Environment values are never printed in environment-change diagnostics.

The script can change after the post-admission witness and before Bash opens it, including while lookup and probes run. Ledger and summary trust the configured `RUNNER_TEMP` route supplied by the runner. If `stoop/` already existed, marker survival across a machine crash is not guaranteed; a crashed runner ends the job. A test-only injected panic can occur before the restore veto; no stock-release trigger for that interval is known. Fault-injection exclusion applies to the stock release profile and published binaries; a custom release build with debug assertions can enable it.

The overlay's limits include:

- Network activity: a network-dependent command can be recorded and skipped. Use `--probe` to check external state.
- The clock and randomness: proofs expire after 7 days (`--max-age`), and `STOOP_FULL=1` re-proves everything.
- Files outside the repository, including toolchains, and output written outside it.
- Files Git does not track, even when the command reads them.
- Another process changing the repository during a run, and the repository root's directory listing.

[Blind spots and how to cover them](https://stoop.build/docs/blind-spots.html)

## Declared inputs, observed inputs

Build caches have to know what a task depends on. Most are told; stoop finds out.

| Tool | How it learns what a task depends on |
|---|---|
| Bazel | Each target declares its sources and dependencies in BUILD files ([docs](https://bazel.build/concepts/dependencies)) |
| Nx | Hashes a target's configured inputs: file sets, runtime values and environment variables ([docs](https://nx.dev/docs/reference/inputs)) |
| Turborepo | Hashes every git-tracked file in the package by default; `inputs` narrows it ([docs](https://turborepo.dev/docs/crafting-your-repository/configuring-tasks)) |
| `actions/cache` | You compose the key, usually from `hashFiles()` over globs you choose ([docs](https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching)) |
| **stoop** | Observes tracked files and names the command accesses through its overlay |

Those tools also offer task graphs and, in Bazel's case, remote execution. stoop restores outputs a command names with `--restore`; it is one binary around one command and works inside any of them.

## Let an agent use it

`stoop mcp` serves stoop to an MCP client such as Claude Code, Cursor or VS Code. An agent can ask what would run and why (`explain`), read the recorded proofs, drop one, and read the agent guide. It runs a command only if you start the server with `--allow-run`.

```sh
stoop mcp --print-config    # the config to paste into your client
```

The [MCP reference](https://stoop.build/docs/mcp.html) covers the tools, the scope, and what the server never does. The guide agents read first is at [stoop.build/AGENTS.md](https://stoop.build/AGENTS.md).

## Roadmap

Today a skip needs byte-equal inputs. The plan loosens that only where it can be shown not to hide a change:

- Executable hashing: Hash what loads, ignoring build ids, timestamps and debug sections.
- Normalized source: Ignore comment and whitespace edits, per language.
- Coverage granularity: Tie a test to the code it actually ran.
- A determinism check: Run twice at record time and refuse to record a step that disagrees with itself.
- Static vetoes: Refuse to skip a step whose code calls the clock or a random source.
- Remote output stores: Share captured outputs without a local directory or CI cache.

[The roadmap, with the reasoning](https://stoop.build/docs/roadmap.html)

## Documentation

The [field guide](https://stoop.build/docs/getting-started.html) covers [getting started](https://stoop.build/docs/getting-started.html), [how it works](https://stoop.build/docs/how-it-works.html), [CI recipes](https://stoop.build/docs/ci.html), [every flag](https://stoop.build/docs/cli.html), [the MCP server](https://stoop.build/docs/mcp.html), [`.stoopignore`](https://stoop.build/docs/stoopignore.html), [blind spots](https://stoop.build/docs/blind-spots.html) and the [FAQ](https://stoop.build/docs/faq.html). The site's source is in [`site/`](site/).

## Build

```sh
cargo build --release
cargo test        # the end-to-end tests need Linux
```

MIT licensed.

<p align="center">
  <img alt="The Bushido Collective seal" src="assets/bushido-seal-on-light.svg#gh-light-mode-only" width="32">
  <img alt="The Bushido Collective seal" src="assets/bushido-seal-on-dark.svg#gh-dark-mode-only" width="32">
</p>

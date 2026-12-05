<p align="center">
  <img alt="stoop" src="assets/stoop-logo-on-light.svg#gh-light-mode-only" width="300">
  <img alt="stoop" src="assets/stoop-logo-on-dark.svg#gh-dark-mode-only" width="300">
</p>

<h3 align="center">Run only what matters.</h3>

<p align="center">
  Wrap a command. <b>stoop</b> traces every file it reads, and skips it when none of them changed since it last passed.<br>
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
  <img src="https://img.shields.io/badge/tracing-Linux%20x86--64%20%7C%20arm64-4b5868" alt="Tracing: Linux x86-64 and arm64">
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

<p align="center"><sub>Captured, not typed: a fresh clone of stoop building itself, Linux arm64 in a throwaway container, stoop at <code>c9082e1</code>. Only cargo's progress lines are cut.</sub></p>

## How it works

1. **Watch.** The command runs under a tracer (ptrace plus a seccomp filter that stops file operations and selected descriptor and connection calls). Every path the process tree opens, executes, looks up or lists is noted.
2. **Record.** When the command passes, stoop writes a proof: each path with a hash of every byte, files looked for and absent, directory listings, symlink targets, the environment, and what the run wrote inside the repository.
3. **Compare.** Next time it checks the recorded inputs, environment, network permission, effective ignore rules, and outputs. If they match, the command is skipped.
4. **When unsure, run.** No proof, an expired proof, a trace that might be incomplete, a read of `.git`, or use of the network: the command runs and nothing is recorded.

By default, the proof key includes the command and its working directory relative to the repository root. The root is the nearest ancestor containing a `.git` directory or file, so a nested repository uses its own root. Without `.git`, the working directory is the root. `--root DIR` chooses a root explicitly. Paths inside it are stored relative to it, so a proof stored with the checkout can move with it.

Proofs live in `<root>/.stoop` unless `--store DIR` or `STOOP_STORE` chooses another store. An external store includes the Git origin URL in automatic keys, keeping different repositories apart while allowing checkouts of the same origin to share proofs. Without an origin, stoop uses the root's absolute path, so moving that root gives it a cold cache in an external store. Explicit `--key` names remain unchanged, but a proof still has to match the working directory and repository scope.

Proofs are specific to their operating system, architecture, tracer and tracer version. A Linux x86-64 proof cannot skip a Linux arm64 command, even in a shared store. Tracer version 15 and the planner treat version 14 and older proofs as cold because earlier Unix socket peer checks could miss an outside holder. Proof format 6 records environment relevance and whether a forced variable was unset; older proof formats stay cold. Update every reader sharing a store before relying on these checks. `stoop ls` shows each proof's platform and the newest proof's recorded run time, or `took ?` when unknown. A skip also reports the recorded run time when available; that time includes tracing overhead. macOS runs commands without tracing and never skips.

Up to 8 proofs are kept per key, so steps that leave no output in the repository (tests, lint, type checks) can also skip after a revert.

Failed recording runs normally retain prior proofs. A failed forced run with a matching proof drops the key's local proofs; `STOOP_DROP_ON_FAILURE=1` extends this to other failed recording runs, including a plain fallback after a timed-out lookup, whose cleanup uses a bounded lock wait. If cleanup cannot remove a proof, stoop reports that it marked the key refused; `stoop forget KEY` clears the refusal in the same store. If the marker cannot be written either, stoop warns that an old proof may still be used. Copies on a sync remote, if any, are not invalidated. The action sets the switch for record-role jobs using the binary in on or shadow mode.

## One step in GitHub Actions

After checkout, add the action once, then wrap the commands you want it to check:

```yaml
steps:
  - uses: actions/checkout@v4
  - uses: jwaldrip/stoop@dfbc8ddd13e31954b16f0477a1146a33fee18963
  - run: stoop run -- cargo test
```

The action installs stoop and manages the job's cache. The first default-branch push, schedule, or workflow-dispatch attempt uses the record role; pull requests and re-runs check existing proofs and run misses without recording. Grant the recording job `id-token: write` to attest a store that pull requests can verify. Without an attestation, check jobs run cold. To wrap every shell step instead, set `defaults.run.shell: stoop sh {0}` at the job level.

See [CI recipes](https://stoop.build/docs/ci.html) for trust limits, shadow mode and other providers.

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
| Repository inputs | Compared against the selected git tree and earlier recorded step outputs |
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

The installer places the binary in `~/.local/bin`. Set `STOOP_INSTALL_DIR` to another user-owned directory or `STOOP_VERSION=v0.1.0` to pin a release. Run the saved script with `--help`, `--dry-run`, or `--uninstall` for more options. `STOOP_RELEASE_BASE` is only for a local loopback test server.

The SHA-256 check detects corruption and a tampered mirror, but a compromised release could replace both the archive and its checksum. When `gh` is installed, the installer verifies GitHub build provenance; otherwise it reports that the check was skipped. Provenance identifies the build, not whether its source is safe. `curl | sh` trusts the domain and TLS to deliver the installer.

Tracing needs Linux on x86-64 or arm64. On macOS and Windows stoop runs commands untraced, never records, and never skips. macOS has one opt-in diagnostic: set `STOOP_DTRACE_DIAGNOSTIC=1` on a macOS runner with passwordless `sudo` to run the command once under DTrace and print what it did; that report is never recorded. The blind spots section says what it cannot show. There is no Windows installer yet: build it with `cargo build --release`. On Windows, `stoop mcp`, `stoop plan` and `--status-fd` are not available, and `stoop sh` needs Git for Windows' `bash` on `PATH`: it skips the WSL launcher in System32 when it finds another `bash.exe` on an absolute `PATH` entry, and uses the bare name otherwise, which Windows can resolve to that launcher.

### Wrapper status protocol

On Unix, `stoop run --status-fd N -- command ...` writes JSON lines to an inherited, writable descriptor numbered 3 or higher. Use a fresh private pipe or file, drain it concurrently, and preserve every byte through EOF. Stoop sets close-on-exec so the command cannot write to that descriptor. Windows does not support this option.

`{"event":"launched"}` is written before stoop attempts to start the command. It can precede a failed spawn, so it means the command **may** have started. A final `event: "result"` object contains `decision` (`ran`, `skipped`, or `refused`), `how`, `key`, `traced`, `exit`, and `started`. A successful restore adds `restored` with `entries` and `bytes`. A hook refusal can include `reason`. `exit` is the process exit status; a command that exits 2 still has `started: true`. Existing exit codes do not change.
`how` is `recorded`, `unrecorded`, `failed`, `untraced`, `units`, `skipped`, or `refused`. `key` is the selected proof key, or null on a hook refusal. `traced` is a boolean on ordinary outcomes and null on a refusal. `started` means the launch event was written, so it may be true even if the spawn failed. A result describes the completed decision; the launch event is the conservative source for retry safety.

After stoop has exited and the complete, intact stream has been read, a wrapper may retry plainly only if there is no `launched` event and no `skipped` result. If `launched` is present without a result, the outcome is unknown: do not retry. Treat a truncated, lost, replaced, or otherwise untrustworthy stream as unknown too. The command or a helper may have had side effects even when stoop exits abnormally. A skipped result is success, not a request to retry. The launch event is conservative and can appear even when a spawn fails or a diagnostic cannot start.

| Path | Status and command |
|---|---|
| Unknown option, invalid `STOOP_PASS_ENV`, or refused descriptor | No line; command not started |
| Hook refusal | Refused result; command not started |
| Invalid restore or store route, conflicting hook configuration | Refused result; command not started |
| Unusable proof store | May run without recording; launch event before command |
| Expanded or ambiguous hook shapes | May run the resolved full form; launch event before command |
| `STOOP_OFF` or untraced platform | Launch event before command, then result |
| Stoop killed or crashes after launch | Launch event remains; result may be absent, so outcome is unknown |
| Valid proof skip | Skipped result, no launch event; do not rerun |

Helpers such as probes can run before the command and may have side effects. This contract covers the wrapped command, not those helpers. A wrapper must provide its own suitable plain command when hooks transform arguments. A separate `--status-file` option is not provided: callers can open a file and pass its descriptor, avoiding file ownership and replacement ambiguity.

Linux traces `openat2` with `RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`, and `RESOLVE_NO_MAGICLINKS` for relative paths without `..` or followed symlinks. It refuses other resolution flags, paths beneath `/proc`, shared argument memory, shared descriptor tables or filesystem contexts, and detected resolution races. Creating a missing final component without `O_EXCL` is also refused.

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

On a traced `stoop run`, a recognized test, lint or build runner may produce a
line such as `stoop: observed jest via npm (diagnostic only)`. This names
successful launches seen through wrappers. It does not change the command or
split its tests, and the observation is not saved in the proof. Warm skips,
`--quiet`, `--no-record`, `stoop sh`, and `stoop explain` omit the line.
Observation stops after 1,024 captured execs, 1,024 tracked tasks or 1,024
pending child stops, or when an exec has more than 128 arguments or 16 KiB of
argument bytes. Runners observed before a limit can still be reported; the
command continues unchanged.

## Changed-unit hook

Mark where a test command accepts test files, and optionally identify those files:

```sh
stoop run -- npx jest '{changed:*.test.ts}'
```

Always single-quote the placeholder. Stoop refuses the shell-mangled forms before anything runs. On Linux x86-64 and arm64, a changed run of a recorded suite can launch the command once per unit, storing each unit's proof when its launch exits 0 and reads its own unit file. With `STOOP_SPLIT` off, that pass runs once per suite until `stoop forget --units <suite-id>` clears it. A launch that reads another unit's file, writes a unit's file or a path another unit's proof names, or exits 0 without reading its own file disables the suite instead. Otherwise the command runs in full, with the placeholder and its option removed. On Linux and macOS, `stoop explain` counts files matching the filter without launching the command or saving per-unit proofs. Windows reports an unknown unit universe. The [CLI reference](https://stoop.build/docs/cli.html#changed-hook) covers filters, quoting and option rules.

A suite can set `unit_env` for unit launches while leaving the full command's environment unchanged. The overrides must preserve each test's result and repository file behavior apart from runner-cache effects. Python's bytecode cache can prevent a unit from reading its source; see the [pytest recipe and its limits](https://stoop.build/docs/blind-spots.html#unit-env). Attribution passes and completion learn proofs on local traced runs, not while `CI` is set.

## What it sees, and what it can't

| Counts as an input | How |
|---|---|
| Files read, executed, looked up or listed | Traced; every byte hashed, inside the repository and out |
| A file that was absent and appears | Recorded as absent inside the repository |
| The environment | Names in the command text or a traced text input, plus implicit runtime variables. `--env NAME` forces a name to count; `--ignore-env NAME` exempts it |
| External state you can check | `--probe CMD`: its output must match for a skip |
| What the run wrote in the repository | Must still be in place for a skip, unless named with `--restore` and absent; throwaway output goes in `.stoopignore` |

Before saving a proof, stoop also checks eligible inputs for changes during the run. Paths that overlap the command's own writes or lack a reliable physical route keep the earlier behavior. A timestamp, xattr or bind-alias change made by the command can make stoop refuse to record. Threads that share a working directory or descriptor table can redirect a path during a call. A raced call can be attributed to a file it did not affect, so an outside edit to that file can be recorded even if its earlier read route was observed correctly. [Read the limits](https://stoop.build/docs/blind-spots.html#mid-run-edits).

Environment relevance is a heuristic. `CI_` names count only when named by the command or a traced text input, or forced with `--env`. Other names also count when on the [implicit runtime allowlist](https://stoop.build/docs/how-it-works.html#env). Variables read implicitly by another library, named only in a binary, or assembled dynamically can be missed. Use `--env NAME` for those dependencies. A text input larger than 4 MiB, unreadable, or changed during scanning makes the scan count all candidate variables, including `CI_` names. Newly appearing names are checked against the recorded input files.

Changed-unit hooks keep their existing ambient-environment policy rather than scanning input files for names. The `GITHUB_`, `RUNNER_`, `ACTIONS_`, `INPUT_`, and `STOOP_` prefixes are excluded unless the command names them or `--env` forces them. Shell bookkeeping names and curated or learned volatile values, including some `CI_` names, can also be excluded. A change to a counted name runs the full command instead of a unit subset. Use `--env NAME` when a script reads an otherwise excluded name.

The script can change after the post-admission witness and before Bash opens it, including while lookup and probes run. Ledger and summary trust the configured `RUNNER_TEMP` route supplied by the runner. If `stoop/` already existed, marker survival across a machine crash is not guaranteed; a crashed runner ends the job. A test-only injected panic can occur before the restore veto; no stock-release trigger for that interval is known. Fault-injection exclusion applies to the stock release profile and published binaries; a custom release build with debug assertions can enable it.

stoop sees files. It can't see:

- **The network.** A run that connects out isn't recorded, and stoop names where it connected. Cover it with `--probe`, or pass `--allow-network`.
- **The clock and randomness.** Proofs expire after 7 days (`--max-age`), and `STOOP_FULL=1` re-proves everything. Run that nightly.
- **Services outside the process tree**, and output written outside the repository.

[Blind spots and how to cover them](https://stoop.build/docs/blind-spots.html)

## Declared inputs, observed inputs

Build caches have to know what a task depends on. Most are told; stoop finds out.

| Tool | How it learns what a task depends on |
|---|---|
| Bazel | Each target declares its sources and dependencies in BUILD files ([docs](https://bazel.build/concepts/dependencies)) |
| Nx | Hashes a target's configured inputs: file sets, runtime values and environment variables ([docs](https://nx.dev/docs/reference/inputs)) |
| Turborepo | Hashes every git-tracked file in the package by default; `inputs` narrows it ([docs](https://turborepo.dev/docs/crafting-your-repository/configuring-tasks)) |
| `actions/cache` | You compose the key, usually from `hashFiles()` over globs you choose ([docs](https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching)) |
| **stoop** | Traces the files the command actually opened, executed, looked up or listed |

Those tools do things stoop doesn't, like task graphs, restoring cached outputs and, in Bazel's case, remote execution. stoop is one binary around one command, and it works inside any of them.

## Let an agent use it

`stoop mcp` serves stoop to an MCP client such as Claude Code, Cursor or VS Code. An agent can ask what would run and why (`explain`), read the recorded proofs, drop one, and read the agent guide. It runs a command only if you start the server with `--allow-run`.

```sh
stoop mcp --print-config    # the config to paste into your client
```

The [MCP reference](https://stoop.build/docs/mcp.html) covers the tools, the scope, and what the server never does. The guide agents read first is at [stoop.build/AGENTS.md](https://stoop.build/AGENTS.md).

## Roadmap

Not built yet. Today a skip needs byte-equal inputs; the plan loosens that only where it can be shown not to hide a change:

- **Equal build artifacts:** skip downstream steps when a rebuild produced the same bytes.
- **Normalized source:** ignore comment and whitespace edits, per language.
- **Coverage granularity:** tie a test to the code it actually ran.
- **A determinism check:** run twice at record time and refuse to record a step that disagrees with itself.
- **Static vetoes:** refuse to skip a step whose code calls the clock or a random source.
- **Restored outputs:** let a skip put back what the command produced.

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

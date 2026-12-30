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
  <a href="https://reports.stoop.build/jwaldrip/stoop"><img src="https://metrics.stoop.build/b/w62jzlh2cyxatx6qmrkvehe5ap.svg" alt="Net CI time saved in this repository over the last 30 days"></a>
  <img src="https://img.shields.io/badge/overlay-Linux%20%7C%20macOS%20%7C%20Windows%20source-4b5868" alt="Overlay: Linux, macOS and Windows source builds">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-4b5868" alt="MIT license"></a>
</p>

<p align="center">
  <img src="assets/readme-hero-light.jpg#gh-light-mode-only" alt="A murmuration of thousands of starlings over a frosted marsh, and one peregrine diving at a single bird at its edge." width="100%">
  <img src="assets/readme-hero-dark.jpg#gh-dark-mode-only" alt="A murmuration of thousands of starlings over a frosted marsh, and one peregrine diving at a single bird at its edge." width="100%">
</p>

## Run the checks your change affects

Edit a README and push. Does the test suite need to run? That depends on whether the tests read the README.

Wrap the test command with `stoop run --`. Stoop watches what the command reads through a filesystem overlay. After a passing run, it can skip the same command when the inputs and required outputs still match.

<p align="center">
  <img src="assets/demo-terminal-light.png#gh-light-mode-only" alt="Terminal: stoop records a tracked file, skips an unchanged run, then explains that an edit makes the command run." width="760">
  <img src="assets/demo-terminal-dark.png#gh-dark-mode-only" alt="Terminal: stoop records a tracked file, skips an unchanged run, then explains that an edit makes the command run." width="760">
</p>

<p align="center"><sub>Captured from the overlay on Linux x86-64. Environment diagnostics are omitted from the explanation.</sub></p>

## Try it

```sh
curl -fsSL https://stoop.build/install.sh | sh
```

Pinning a version, the provenance check and the uninstall flags are in the [reference](docs/reference.md#install-details).

```sh
stoop run -- cargo test        # skip or run
stoop explain -- cargo test    # say what would run and why (exit 1 if it would run)
stoop ls                       # list proofs
```

## How it works

1. **Record a passing run.** A proof describes tracked files, missing names, directory listings, relevant environment variables and outputs. Stoop can also keep copies of files the command created.
2. **Check the proof.** Stoop compares those inputs, the ignore rules, outputs and any probe results. A match lets it skip the command.
3. **Run on a miss.** Without a matching proof, the command runs. An incomplete observation can prevent Stoop from recording the result.

If a launch or teardown failure leaves command start or cleanup uncertain, Stoop does not retry and can return 1 without a proof.

On Linux x86-64 and arm64, if no overlay tier starts the command, stoop tries the ptrace tracer and reports the fallback on stderr. This can happen when user namespaces or `/dev/fuse` are unavailable, or `/proc` is masked.

If the tracer cannot start either, or the overlay cannot start on macOS or Windows, the command runs once without a proof and returns its own exit status. See [how the fallback works](https://stoop.build/docs/how-it-works.html#trace).

The full rules for what counts as an input, how proofs are keyed and stored, and what happens on failure are in the [reference](docs/reference.md).

## What stoop watches

| Counts as an input | How |
|---|---|
| Files the command reads | Tracked files count by content and execute bit. Protected inputs such as `.env.test` keep their fingerprints even when Git ignores them |
| Files the command only inspects | A clean, nonempty tracked file can count by presence and execute bit. A committed edit can skip if the command only checked that the file exists. See [metadata limits](https://stoop.build/docs/blind-spots.html#metadata) |
| Absent names and directory listings | A witnessed missing protected input must stay absent on disk. Ordinary untracked names are held absent from Git. Listings count tracked names below the root, including new matches for a glob |
| The environment | Stoop checks the command and input bytes for names; runtime settings can also count implicitly. See [environment variables](https://stoop.build/docs/environment.html) |
| External state you can check | `--probe CMD`: its output must match for a skip |
| What the run wrote in the repository | Must still be in place for a skip, unless stoop kept a copy (the files the run created, or paths named with `--restore`) and it is absent; throwaway output goes in `.stoopignore` |


CI metadata, including `CI`, and `STOOP_*` controls are omitted by default. Use `--env NAME` or `STOOP_ENV` for a dependency, or `--enable-ci-env` / `STOOP_ENABLE_CI_ENV=1` to restore ordinary relevance for both families.

[Blind spots and how to cover them](https://stoop.build/docs/blind-spots.html)

## Limits

The overlay's limits include:

- Network activity: an overlay run can be recorded and skipped even when it uses the network. Use `--probe` to check external state. The Linux tracer refuses to record network or local-service connections unless `--allow-network` or a `--probe` is supplied.
- The clock and randomness: proofs expire after 7 days (`--max-age`). Scheduled runs reuse them like any other run.
- Files outside the repository, including toolchains, and output written outside it.
- Files Git ignores. Protected inputs are the exception: the proof can share a repository-relative name and fingerprint or a witnessed absence. Shared passes check protected state on disk, including before the first write. By default the planner leaves protected inputs to the runner. Set `STOOP_PLAN_PROTECTED_FROM_GIT=1` on the plan job, or set the `plan-protected-from-git` action input to `1`, only if your job setup writes no protected files into the workspace. With that promise, the planner compares protected regular inputs tracked in the planned tree by content and execute bit on non-Windows runners, and verifies an absence from both the tree and its checkout. Protected write priors, paths under submodules, and present untracked inputs remain unplannable. A missing or different salt makes a keyed fingerprint mismatch and the job runs. A directory that only matches a protected file rule is shared by its name and permission bits, and only while every level of its path is a real directory on disk. `STOOP_ENV_SALT` keys fingerprints of protected files and environment values. Without a salt, a reader can test guesses about low-entropy values.
- Another process changing the repository during a run, and the repository root's directory listing.
- A command that renames an existing folder and then reads a file inside it can miss that file's prior bytes and produce a stale skip ([issue #330](https://github.com/jwaldrip/stoop/issues/330)).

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
      - uses: jwaldrip/stoop@v0
        with:
          scope: test
      - run: cargo test
```

The `v0` tag moves to each verified v0 release. For stricter supply-chain control, pin the commit SHA behind a specific release tag instead.

Passes are shared through the [hosted pass service](#proofs-across-refs), now in public beta. When a job can't use it, such as in a private repository without `STOOP_SECRET_KEY`, the action installs stoop and manages the job's cache:

- A job that can write the Actions cache uses the record role, whatever its ref or event: it restores the scoped store, skips matching commands, records eligible runs, and saves the store.
- A job that cannot write the cache, such as one with a read-only cache mode, uses the check role: it uses existing proofs and runs misses without recording.

Grant the job `id-token: write` so the action can attest the store it saves. The action hashes the scoped store before attesting it and verifies any attestation it finds before using a restored store. A check job cannot use a store without an attestation.

GitHub scopes each cache to the ref that saved it, so a pull request reads the default branch's cache and its own, not another pull request's. The cache alone does not carry proofs between pull requests or into the merge queue; [Proofs across refs](#proofs-across-refs) covers how commands share a pass.

See [CI recipes](https://stoop.build/docs/ci.html) for planning, trust limits and other providers.

### Proofs across refs

Stoop runs a [hosted pass service](https://stoop.build/docs/ci.html#managed-passes), in public beta, for GitHub Actions, GitLab CI, CircleCI and Buildkite. A project the service does not admit uses the local store. A pass from one branch lets a clean job on another skip and replay its output. There is no URL to set and no relay to start: keep your `stoop run` commands.

A public project needs no secret: Stoop holds its key and can read its logs and outputs. A private project creates a key once and saves it as a CI secret, and only that key decrypts its passes:

```sh
stoop ci key | gh secret set STOOP_SECRET_KEY
```

On GitHub, pass that secret to the action step as `env: STOOP_SECRET_KEY`. Without it, a private project's checks still run and exit normally, and nothing is shared through the hosted service. The [CI recipes](https://stoop.build/docs/ci.html) have the setup and upload limits. You can also [run your own pass service](https://stoop.build/docs/ci.html#shared-passes).

Your runners encrypt saved outputs, replay logs and job receipts before upload. With your own key, Stoop's service receives metadata but can't read those objects. On GitHub, the planner looks up each command by key and job environment, then verifies its recorded inputs and checks for a contest. It does not query GitHub run history. Push and merge-group runs can establish environment witnesses; pull-request runners can reuse passes but do not establish witnesses.

With the artifact relay, a merge queue can use the pass a pull request just earned. In a private repository the Action shares a successful command through a GitHub artifact as soon as it records the proof. There is no minimum run time. The same command on another branch can skip if its inputs still match, even in a different job or workflow. A changed source file, relevant environment variable or probe still runs the command.

If two copies race, a Linux command running in its own overlay PID namespace can exit early and use the winner's verified result. A command with consumable stdin or other shared I/O, or one that has printed or started writing, finishes normally. Missing logs or outputs never count as a successful handoff.

Reading artifacts needs `permissions: actions: read`. An artifact-relay pass includes command lines, paths, logs and captured outputs, up to 8 MiB, kept for one day by default. Anyone who can read the repository's artifacts can read these too. Public repositories must opt in with `relay: on`. Set `relay: off` to disable artifact sharing. Hosted passes disable the artifact relay and Actions cache rather than falling back to plaintext.

## Restore what a run created

A run that succeeds keeps what it created: a directory it made, and each file it made in a directory that was already there. On a later skip stoop puts back whatever is absent, so a fresh checkout that skips a build also gets its `dist/` back. A file the run only changed is not kept: a fresh checkout holds the old version, and a restore never replaces what is in place.

When every kept path is absent, the skip restores them. When they are all in place and identical, the command is skipped as before. When some are present or any differs, the command runs.

Two switches change the choice:

```sh
stoop run --restore dist -- npm run build   # keep dist as the file output
stoop run --no-outputs -- npm run build     # disable automatic outputs and logs (or set STOOP_NO_OUTPUTS=1)
stoop prune --outputs
```

`--restore PATH` names outputs instead. Since 0.4.0 the path must be inside the repository and absent before the run. A run that names paths accepts only a proof that named the same paths; a run that names none accepts only a proof stoop chose itself.

Capture has limits:

- A command that scatters more than 256 separate files over existing directories keeps nothing and says so. Name what to keep with `--restore`.
- Stoop checks file sizes before reading the contents. Above 512 MiB, it can record the proof but keeps no output bundle. A `target` directory that large won't be restored from the Actions cache.
- Windows keeps nothing.

Output pruning removes unreferenced manifests and objects after a one-hour grace period by default. Captured bytes are plaintext in the output store and any shared cache. A secret guard refuses to capture outputs when a file appears to hold a secret, such as a secret-named environment variable's value, a common credential shape, or a name like `.env`. It records the proof without outputs instead.

See the [restore limits](https://stoop.build/docs/cli.html#opt-restore) and the [secret guard](https://stoop.build/docs/cli.html#opt-secret-guard).

### Captured logs

On Unix, when neither stdout nor stderr is a terminal, or the job runs on CircleCI or Buildkite, whose terminals nobody watches, a successful observed run also records its log. A matching skip replays it; if the required log is missing, refused or unreachable, the command runs again.

Proofs recorded before log capture, in a terminal, or with `--no-outputs` have no log, so a CI run requiring a log reruns those steps. `--no-outputs` and `STOOP_NO_OUTPUTS=1` disable log capture. Windows neither captures nor requires logs.

### Log safety

The log is compressed but stored as plaintext in a separate object from captured files. stoop keeps the first 1 MiB and last 3 MiB, reporting omitted bytes during replay. The secret guard checks kept log bytes; `STOOP_CAPTURE_ALLOW` can exempt the path `stoop:log`.

stoop refuses logs containing NUL, a workflow add-mask command, or detected secrets. It also refuses a stream held open by a child for more than two seconds or a reader that closes early. It reports `stoop: log not stored: REASON`; a later run requiring that log runs again.

### Log replay

Replay preserves recorded chunk order across stdout and stderr, though separate pipes make their interleaving approximate. It neutralizes GitHub workflow commands, strips control characters and escape sequences other than color, and does not recreate annotations or groups.

Captured commands see pipes even when their original destination was a file or `/dev/null`; their `isatty` results are false. On CircleCI and Buildkite that means a command loses the colors it would print to the job's terminal. `STOOP_DEBUG` messages emitted during the capture are included.

## Experimental job planning

`stoop plan --ci` evaluates recorded job proofs before other runners start. A separate required aggregate verifies the plan and every scheduled check. The trust model, inputs and JSON output are in the [reference](docs/reference.md#experimental-job-planning).

## Declared inputs, observed inputs

Build caches have to know what a task depends on. Most are told; stoop finds out.

| Tool | How it learns what a task depends on |
|---|---|
| Bazel | Each target declares its sources and dependencies in BUILD files ([docs](https://bazel.build/concepts/dependencies)) |
| Nx | Hashes a target's configured inputs: file sets, runtime values and environment variables ([docs](https://nx.dev/docs/reference/inputs)) |
| Turborepo | Hashes every git-tracked file in the package by default; `inputs` narrows it ([docs](https://turborepo.dev/docs/crafting-your-repository/configuring-tasks)) |
| `actions/cache` | You compose the key, usually from `hashFiles()` over globs you choose ([docs](https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching)) |
| **stoop** | Observes tracked files and names the command accesses through its overlay |

Those tools also offer task graphs and, in Bazel's case, remote execution. stoop restores the outputs a command creates; it is one binary around one command and works inside any of them.

## Let an agent use it

Ask "Would `cargo test --locked` run here, and why?" The [Stoop plugin](plugins/stoop) checks local proofs without launching the test. Its four skills cover setup, explaining reruns, running checks and configuring GitHub Actions.

[Install Stoop](#try-it) 0.17.1 or later on Linux or macOS. Make sure `stoop --version` works on the agent's `PATH`, then pick your client:

```sh
# Claude Code
claude plugin marketplace add jwaldrip/stoop
claude plugin install stoop@stoop

# Codex
codex plugin marketplace add jwaldrip/stoop
codex plugin add stoop@stoop

# omp
omp plugin marketplace add jwaldrip/stoop
omp plugin install stoop@stoop
```

Start a new session inside a Git repository. The plugin registers `stoop mcp` for you. Its `forget` tool can drop a local proof, but the server can't run commands. The `stoop-run` skill uses the agent's normal shell permissions.

For a standalone MCP connection, including Cursor and VS Code, use `stoop mcp --print-config` instead. See the [plugin and MCP reference](https://stoop.build/docs/mcp.html) and [agent guide](https://stoop.build/AGENTS.md).

## Platforms

Linux tries four mount tiers in order: `fuse-userns`, `fuse-sudo`, `nfs-sudo`, then `fuse-host`. The first three use private namespaces; the last is visible host-wide. `STOOP_OVERLAY_TIERS` selects or reorders tiers for diagnosis.

macOS uses a loopback NFS mount. If `mount_nfs` is refused, check the Network Volumes privacy permission. A process working in the repository root can prevent recording; see the [macOS limits](https://stoop.build/docs/blind-spots.html#macos-busy).

Windows source builds use a built-in SMB server and need build 26100 or later. There is no Windows release binary yet. Run `stoop doctor` to check the host. The full Windows notes are in the [reference](docs/reference.md#building-and-running-on-windows).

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

The [field guide](https://stoop.build/docs/getting-started.html) covers:

- [Getting started](https://stoop.build/docs/getting-started.html) and [how it works](https://stoop.build/docs/how-it-works.html)
- [CI recipes](https://stoop.build/docs/ci.html) and [every flag](https://stoop.build/docs/cli.html)
- [The MCP server](https://stoop.build/docs/mcp.html) and [`.stoopignore`](https://stoop.build/docs/stoopignore.html)
- [Blind spots](https://stoop.build/docs/blind-spots.html) and the [FAQ](https://stoop.build/docs/faq.html)

The [reference](docs/reference.md) holds the details that do not fit a README, and the [overlay measurements](docs/overlay-measurements.md) show workload timings across hosted runners. The site's source is in [`site/`](site/).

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

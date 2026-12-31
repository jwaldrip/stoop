# Reference

The details that do not fit the README. The [field guide](https://stoop.build/docs/getting-started.html) is the place to start.

## What counts as an input

A command that reads a tracked file depends on its bytes and execute bit. If the overlay sees only a lookup, a stat or a listing with attributes, a clean, nonempty regular file can count by presence instead. For example, after `test -f README.md && cat src/main.rs`, a committed edit to `README.md` can skip. Editing `src/main.rs` or removing `README.md` makes the command run.

Presence requires the same tracked path, file type and execute bit. The file must stay nonempty and match its own checkout's Git index. A kernel can answer a read past EOF without contacting the overlay. A data-capable open or NFS read permission check therefore keeps the file's fingerprint, even without a visible read. That check alone does not supply environment names. An unstaged edit can change the result of `git diff`. Both cases need a stricter check. Ambiguous paths and files whose raw bytes cannot be matched to the index keep their content checks. If a result depends on size or modification time, add a `--probe` for that value. Older proofs keep their original checks until replaced.

In a Git repository, the files that can count are Git's current list: tracked files, plus untracked files Git does not ignore, whether or not they were ever added. Creating, editing or deleting one that the command read runs it again. Files outside the project never count.

A directory listing counts those names after ignore rules, except at the repository root. Adding `src/b.rs` changes a listing used by `cat src/*.rs`. Stoop sees the listing, not the glob, so adding `src/notes.txt` can trigger the same run. Outside Git, and inside a nested repository or submodule, every file and name counts.

Paths Git ignores are held as absent at their topmost ignored prefix. Removing them from the ignore file, or `git add -f`, makes a matching proof run again. Protected regular inputs such as `.env.test` count by fingerprint even when Git ignores them. A failed lookup must still be absent on disk. Before the first write to a protected file, Stoop records the original fingerprint or the absence it observed. Shared passes recheck that state on disk. A link with a protected name still prevents sharing, and so does a directory under a rule that names one: `.aws`, `.ssh`, `.gnupg` and `.docker/config.json`. A directory that only matches a protected file rule is shared by its name and permission bits, and only while every level of its path is a real directory on disk. Nothing beneath it is shared, no listing and no link target, and a pass that names anything beneath it stays local. The relay can share the relative name and fingerprint or witnessed absence. Set `STOOP_ENV_SALT` to key fingerprints and prevent readers without the salt from testing guesses. By default protected inputs remain unplannable. Setting `STOOP_PLAN_PROTECTED_FROM_GIT=1` on the plan job, or the `plan-protected-from-git` action input to `1`, promises that job setup writes no protected files into the workspace. With that promise, the planner compares protected regular inputs tracked in the planned tree by content and execute bit on non-Windows runners, and checks recorded absence against both the tree and its checkout. Paths below submodules, untracked present inputs and protected write priors remain unplannable. A missing or different salt causes a content mismatch and the job runs. Runner checks still compare protected inputs on disk.

Stoop does not count files outside the repository, network activity, the clock, or randomness. Stoop separately fingerprints the Actions event payload when `GITHUB_EVENT_PATH` counts. A toolchain updated in place outside the repository is not detected. A command that renames an existing folder and then reads a file inside it can miss that file's prior bytes and produce a stale skip ([issue #330](https://github.com/jwaldrip/stoop/issues/330)).

By default, the proof key includes the command and its working directory relative to the repository root. The root is the nearest ancestor containing a `.git` directory or file, so a nested repository uses its own root. Without `.git`, the working directory is the root. `--root DIR` chooses a root explicitly. Paths inside it are stored relative to it, so a proof stored with the checkout can move with it.

Proofs live in `<root>/.stoop` unless `--store DIR` or `STOOP_STORE` chooses another store. A store inside the checkout is hidden from the command. A run without a proof may still create the store for local metrics or environment-learning records; `STOOP_OFF=1` disables recording and local metrics. An external store includes the Git origin URL in automatic keys, keeping different repositories apart while allowing checkouts of the same origin to share proofs. Without an origin, stoop uses the root's absolute path, so moving that root gives it a cold cache in an external store. Explicit `--key` names remain unchanged, but a proof still has to match the working directory and repository scope.

Proofs are specific to their operating system, architecture, overlay version and observed view. A Linux x86-64 proof cannot skip a Linux arm64 command, even in a shared store. `stoop ls` shows each proof's platform and the newest proof's recorded run time, or `took ?` when unknown.

Up to 8 proofs are kept per key, so steps that leave no output in the repository (tests, lint, type checks) can also skip after a revert.

A failure on matching inputs invalidates that pass. A failure elsewhere in the workflow does not invalidate successful commands. Set `STOOP_DROP_ON_FAILURE=1` to drop all local proofs for a failed command key, including other input versions. The Action leaves the switch unset. Cleanup after a lookup timeout uses a bounded lock wait. If cleanup cannot remove a proof, stoop marks the key refused; `stoop forget KEY` clears the refusal in the same store. If the marker cannot be written either, stoop warns that an old proof may still be used. Copies on a sync remote, if any, are not invalidated.

## Signed container checks

Use `stoop check` for a deterministic, standalone check you want a developer or agent to run before CI allocates a runner. It does not consult ordinary passes, Git sync, a hosted service or the GitHub Actions planner. No repository trusts a developer by default.

Run `stoop check keygen` on the producer. It prints the Ed25519 **public** key and creates a private `check-key` under `$XDG_CONFIG_HOME/stoop` (default `~/.config/stoop`) without overwriting an existing key. Keep this directory outside the checkout. Anyone able to use the private key, including an agent running as that user, can assert a result. This is a signed statement by that machine, not hardware attestation.

Commit `.stoop-checks.toml` on a protected branch. Choose a unique repository ID and use the public key printed by `keygen`. For example, this check runs a tracked script on arm64:

```toml
version = 1
repository = "example/project"

[checks.test]
image = "docker.io/library/ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391"
platform = "linux/arm64"
run = ["sh", "ci/test.sh"]
env = { CI = "true" }
max_age = "1d"

[signers.developer]
key = "ed25519:PUBLIC_KEY_FROM_KEYGEN"
checks = ["test"]
```

Use a full image digest and an argument vector. `platform` is `linux/arm64` or `linux/amd64`. The producer and fallback runner must have the matching native CPU. `--engine container` is the macOS default, `--engine docker` the Linux default. On both engines the guest runs as `65532:65532`, with `HOME=/tmp/stoop/home`, `memory = "4G"` by default and a read-only source mount. Logs and artifacts return through separate pipes. Keep secrets out of the declaration. The image needs `/bin/sh`, `mkdir` and `tar`. Network access is off by default. Bake dependencies into the image or explicitly set `network = true` if the result remains reusable despite network access. Stoop does not verify remote responses, the kernel, the clock or the trustworthiness of the producer.

Commit the source, then run `stoop check run test --publish` before pushing the branch. The guest reads the committed Git tree on its own filesystem, not the host checkout. There is no `.git` or untracked content. Tracked edits, including staged files or frozen tests overlaid on a checkout, cause a refusal. Commit such an overlay separately. Submodules and links that escape the tree are unsupported.

### Gate one matching job

Use a trusted CLI installation, workflow and remote. Never take `--trust`, the remote or the choice of job from a pull request. In a fresh checkout, run `stoop check plan test --trust main --format json`. The `skip` boolean applies only to the named check. The combined log goes to stderr so stdout stays machine readable. A missing or rejected result is a successful plan with `skip=false`; malformed invocations fail. Only an explicit, matching `true` can omit the check. For GitHub Actions, after checkout and Stoop setup on the planner and check jobs:

```yaml
jobs:
  plan:
    runs-on: ubuntu-latest
    outputs:
      skip: ${{ steps.test.outputs.skip }}
      check: ${{ steps.test.outputs.check }}
    steps:
      - uses: actions/checkout@v4
      - uses: jwaldrip/stoop@v0
      - id: test
        run: stoop check plan test --trust main --format github
  test:
    needs: plan
    if: ${{ !cancelled() && (needs.plan.result != 'success' || needs.plan.outputs.check != 'test' || needs.plan.outputs.skip != 'true') }}
    runs-on: ubuntu-24.04-arm
    steps:
      - uses: actions/checkout@v4
      - uses: jwaldrip/stoop@v0
      - run: stoop check run test --trust main
```

Keep the planner required. Do not gate unrelated steps, a matrix, deployments or jobs with other side effects on this result. `--format github` requires the checked-out commit to match `GITHUB_SHA`. `run --trust main` also checks for reuse. On a miss it runs the **protected** definition against the candidate tree. If the protected definition itself is unavailable, this command fails rather than substituting a candidate's definition. `run` without `--trust` always executes the local committed definition. `STOOP_FULL=1`, `STOOP_OFF=1` and shadow mode disable skipping. No Actions event does: a scheduled run reuses a pass like any other, and the pass's maximum age is the guard for what a file trace cannot see, such as the clock. `--publish` and `--trust` are mutually exclusive.

### Evidence and outputs

Both sides default to `--remote origin`. The host writes one blob under `refs/stoop-checks/<tree>/<check>/` per publication. A failed push warns and does not change the command's exit code. Treat the log and any outputs as readable by everyone with repository access. They are signed, not encrypted. Use a remote that supports custom refs and protect it from deletion: a writer can withhold results, including later failures. Removing a key from the protected policy revokes its authority on the next fetch. Old records are not removed by ordinary `stoop prune`.

A skip needs an authorized key for this check, the same Stoop version, repository ID, full tree and execution definition, an unexpired successful signature, and the original log and output bytes. `max_age` comes from the protected branch and ranges from `1s` to `7d` (default `7d`). A trusted signer's latest reported failure blocks reuse. Missing bytes, a changed check, a new tree, an unavailable remote or a verification error keep the job in the plan.

For a check with `outputs = ["dist", "report.txt"]`, supply `--into NEW_DIR` at consumption. Every declared root must be present. Stoop restores regular files and directories below a new destination with an existing parent, refusing links, traversal and overwrites. A plan cannot omit this check without restoring its outputs. Transfer that directory to downstream workers yourself or consume the check there with `stoop check run build --trust main --into result`. A published log is limited to 1 MiB and the output tar to 60 MiB. Sensitive or oversized logs are not published as passes. Missing or invalid outputs fail the check. Use `stoop run -- check` to run an executable literally named `check`.

## Workflow setup and shard identity

`stoop ci setup` previews a diff and lists job and command keys. `--write` applies the edit. `--check` exits 1 if setup would change the file and 2 for invalid input. Setup uses `jwaldrip/stoop@v0` by default. Use `--action-ref SHA` for a specific release commit or `--workflow .github/workflows/ci.yml` to select a workflow. `--format json` prints the inventory. `--plan-job` and `--plan-runner` select the planner job ID and runner. Managed planning uses the pass service and does not require Actions read access.

`stoop ci setup --shared-passes managed` selects hosted passes and requires the key. Preview and `--check` make no writes. With `--write`, setup creates the repository's `STOOP_SECRET_KEY` CI secret if it can establish that it is absent and refuses indeterminate states. Initialize from one trusted administrator session at a time: GitHub's secret API is an upsert, so concurrent initialization is not atomic. The action receives the secret only in its own step. See [managed setup and trust](https://stoop.build/docs/ci.html#managed-passes).

For a custom planner workflow, `stoop ci setup --shared-passes managed --key-only --write --repository OWNER/REPO` initializes only the secret, without reading or writing workflows. The same initialization safeguards apply.

The Action accepts `matrix: ${{ toJSON(matrix) }}` and `identity-env:` (one name per line). For a dynamic matrix containing changing metadata, use a stable unique dimension like `matrix: ${{ toJSON(matrix.leg.id) }}`. Pass `--matrix JOB=FILE` to inspect a supplied universe, for example `{"include":[{"leg":{"id":"test-1-of-5"}}]}`. Setup never executes a matrix producer. It only rewrites the scheduling of simple, independent checks. Other actions still require immutable pins. By default it keeps every existing matrix check context. Only specify `--optional-matrix JOB` when none of the legs are required. Review exclusions and the shell change before committing. Require a separate aggregate that verifies the plan and every scheduled check.

`stoop run`, `stoop explain` and `stoop sh` accept repeated `--identity-env NAME` and the newline list `STOOP_IDENTITY_ENV`. Values enter the key as a digest, with missing and empty distinct. Use stable, non-secret names. `STOOP_MATRIX` is JSON. These dimensions partition even an explicit key and leave input validation in place. Setup infers the standard Actions checkout URL from a GitHub origin or `--repository OWNER/REPO`. Without one it reports unscoped base keys. A runtime glob or variable in `stoop run` arguments can prevent a preview. The report marks those keys unresolved.

`stoop plan --ci --format github` emits `skip` and a plan `report`. A literal matrix uses its original expression unless Stoop supplies a filtered `matrix-JOB`. For a generated matrix, pass `--matrix JOB=FILE` with every entry in `include`. Stoop emits the remaining entries, or puts the whole job in `skip` when none remain. A missing universe fails the plan before it writes any outputs.

Set `STOOP_MATRIX_CONTEXT: ${{ toJSON(matrix) }}` on each dynamic job so its recording binds the complete entry, independently of the command key. Use `--neutral-setup JOB` only if it is safe to omit setup and reporting with the check. List their tracked inputs with `--setup-input PATH` for each file or directory. Stoop compares committed paths, modes and contents. Missing or changed inputs keep the work. Declare a custom runner with `--runner LABEL=linux/x86_64` only for a pool with a single platform.

If a job narrows its checkout with a non-cone sparse checkout before its commands, pass `--sparse-env NAME`, where `NAME` is the step variable holding the patterns. The planner then compares that job's passes against what `git sparse-checkout` would write, not the whole commit. The variable is your statement of what the commands see, so no later step may widen the checkout. The patterns must be spelled out in the workflow (matrix values are fine) on a step with no `if`; anything else keeps the runner. A developer's signed pass is compared the same way, so one that saw more than the job's checkout does not count.

For a Namespace `runs-on` pair, declare the `nscloud-...-with-features` pool with `--runner`. A companion `namespace-features:KEY=VALUE` label configures that pool. The planner keeps the feature in the job identity, so changing it cannot reuse the previous job's recording.

The planner reads the checked-out workflow, expands the matrix and queries the pass service by command key and job environment. It verifies the pass and compares its recorded inputs with the planned Git tree, then checks the selected pass again for contests before omitting a job. It does not query GitHub run history. Missing, contested, expired or unverifiable evidence keeps the job running.

The environment witness binds the job's runner, effective configuration, job timeout, matrix entry, setup inputs and steps through the command, including action pins and step timeouts. A variable the workflow declares must also equal the value the pass recorded. The relay keys the environment digest before sending it to the service. A successful execution or a runtime replay can add a witness, letting a pass qualify after a setup change without rerunning the command. A GitHub Actions job of the repository that may write passes can add a witness, on any branch and by any actor: pushes, merge groups, same-repository pull requests and their reviews, schedules, manual and repository dispatches, releases, deployments and branch or tag events. A job from `pull_request_target`, `issue_comment`, `workflow_run` or any other event only reads, and a job running a reusable workflow from another repository cannot add one. A witness from the current run alone cannot authorize an omission.

A step that runs after a command keeps the job running unless it cannot fail a job whose commands passed: it is conditioned on `failure()` or `cancelled()`, sets `continue-on-error: true`, or runs one plain command followed by `|| true`. That last form needs `shell: bash` or `sh` (optionally `-e {0}`) on the step, no `working-directory` or `timeout-minutes`, no variables, quoting or second statement, and a program that is not a shell builtin such as `exit` or `eval`. An omitted job does not run these steps.

Setup before a command must hand it an environment the planner can establish. A script may write `GITHUB_ENV` or `GITHUB_PATH` with `echo` or `printf` outside any condition or loop, using only literals, the step's literal variables and the runner's own paths such as `RUNNER_TEMP`. Only `actions/checkout`, `actions/setup-*`, `actions/cache/restore`, `actions/create-github-app-token`, `pnpm/action-setup`, `oven-sh/setup-bun`, `hashicorp/setup-terraform` and `google-github-actions/setup-gcloud` may join the Stoop action, and their conditions and inputs may not depend on step outputs or computed variables. A program that a setup script starts is assumed not to write those files.

The planner does not run probes or restore outputs. Protected inputs that cannot be checked against the planned Git tree still need a runner; a directory an install made inside `node_modules`, such as an SDK’s `credentials` folder, holds only permission bits and does not. Untraced steps after a traced command can keep a job running, as can unsupported actions or output dependencies. Setup using `vars.*` or `secrets.*` outside the Stoop and lookup-token steps is not plannable. Runner image contents, unpinned tools, outside inputs and time remain assumptions. Peer sharing can still reuse passes on a runner; without managed service witnesses it cannot authorize planner omissions.

`stoop ci verify --needs FILE --matrix JOB=FILE --format json` checks the planner's report and run set against the original inventory and direct dependency results. Pass `toJSON(needs)` from an aggregate job that depends on the planner and every gated job. A retained plan from a previous attempt of this run can qualify. Match each omission to its source job and require a successful job for every other entry, including every scheduled matrix leg. See [generated matrix setup](https://stoop.build/docs/ci.html#dynamic-planning).

## CI run reports

`stoop report ci --repo OWNER/REPO --run ID[:ATTEMPT] [--compare ID[:ATTEMPT]] --output ci.html` uses `gh` to read Actions. The self-contained report separates pre-run omissions, shadow decisions and command skips inside jobs. `--format json` saves the evidence instead. Use `stoop report ci --input ci.json --output ci.html` to render it offline. Choose a new output path. The report contains job names and links, so keep it within the repository's audience. Plain `stoop report` still handles job metrics.

Use `stoop run --always -- COMMAND` or `stoop sh --always SCRIPT` when a verdict has to execute every time. Stoop records timing and the outcome without a pass lookup, recording or replay. A failed verdict still fails the job.

The [CI report Action](https://stoop.build/docs/ci.html#ci-report-action) writes a GitHub summary, uploads HTML and JSON, and returns `artifact-id`. It accepts `github-token` (defaults to the workflow token), `retention-days` (1 to 90, default 7), and an optional local `binary`. A final workflow job reports on its own attempt. A `workflow_run` reporter reads the completed source attempt. On GitHub Actions, hosting defaults to `publish: 'off'`. Only the default branch's `.github/workflows/stoop-report.yml` can publish `public` or `private` reports. `publish-commands` defaults to `'false'`. See [hosted history privacy](https://stoop.build/docs/privacy.html#hosted-history).

GitLab CI, CircleCI, Buildkite and Bitbucket Pipelines jobs that use hosted passes publish private history. `STOOP_HISTORY=off` stops publication, `private` requests it even without sharing, and `public` requires a public source. The same dashboard shows the last 90 days, shared skips, lookup times and individual runs. Full and Ran exclude commands missing a comparison. Set `STOOP_HISTORY_COMMANDS=1` for project-specific hashes and individual decisions. Set `STOOP_HISTORY_USD_MICROS_PER_MINUTE` to price saved time at the job's rate. See [provider history](https://stoop.build/docs/ci.html#provider-history) for optional run metadata.

Gross savings combine verified omissions and skips inside jobs. A rerun excludes copied jobs that finished before the attempt began. Missing evidence, overlapping commands and unverified reruns do not earn extra credit. Historical projections stay separate. A dated README badge reading shows accepted CI job time saved after overhead across 30 UTC dates. Neither figure measures billed runner minutes or emissions.

## Experimental job planning

`stoop plan` can evaluate recorded job proofs before other runners start. At recording, stoop compares each downloaded action tree with the runner's copy and follows nested composite refs. At planning, it resolves refs and downloads the trees again; a moved ref, changed content, or failed verification makes the job run. `STOOP_STRICT_ACTIONS=1` also makes floating remote refs unplannable.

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

The default maximum age is seven days; `stoop plan --max-age` can set a shorter, positive ceiling. The planner does not restore outputs or run probes. A step whose proof kept outputs, by default or with `--restore`, is unplannable, unless every captured root is a tool cache inside an installed package tree (`node_modules/.vite`, `.vite-temp`, `.vitest` or `.cache`): a skipped job has nothing that would read it.

Journal planning without `--ci` refuses steps with a non-empty recorded log. The Actions planner above instead links to the recording or replay job. Commands that stoop on a runner still replay their logs.

JSON output has schema `stoop.plan/1`: top-level `workflow`, `path`, `rev`, `plan_job`, `full`, `skip` and `jobs`. Each job has `id`, `gated`, `decision`, `code`, `detail` and `legs`. Each leg includes its key, decision, record, checked counts, assumed input counts and the first mismatch when available. In GitHub format, `skip` is a comma-delimited output such as `,test,`; the full JSON is also emitted when it fits the output limit.

## Install details

Without a pinned version, the installer finds the latest GitHub release. It places the binary in `~/.local/bin`. Set `STOOP_INSTALL_DIR` to another user-owned directory or `STOOP_VERSION=v0.1.0` to pin a release. Run the saved script with `--help`, `--dry-run`, or `--uninstall` for more options. `STOOP_RELEASE_BASE` is only for a local loopback test server.

The SHA-256 check detects corruption and a tampered mirror, but a compromised release could replace both the archive and its checksum. When `gh` is installed, the installer verifies GitHub build provenance; otherwise it reports that the check was skipped. Provenance identifies the build, not whether its source is safe. `curl | sh` trusts the domain and TLS to deliver the installer.

## How Stoop records a run

Run `stoop run -- COMMAND`. Stoop mounts the checkout through a filesystem overlay so it can see which files the command reads. Use `stoop doctor` if the overlay won't start.

On Linux x86-64 and arm64, a container might lack user namespaces or `/dev/fuse`, mask `/proc`, or refuse writes through the mount. If no overlay tier can start, Stoop can record system calls with ptrace instead. This fallback needs no mount. Stoop reports it on stderr unless you use `--quiet`.

- A missing executable doesn't trigger fallback. Stoop never restarts a command that already ran.
- The overlay doesn't observe network traffic. With ptrace, network and local-service connections prevent recording unless you supply a `--probe` or `--allow-network`.
- A proof identifies what recorded it. The planner needs an overlay proof to leave work out before a job starts. See [diagnostic overrides](https://stoop.build/docs/cli.html#opt-observer).
- Under ptrace, SIGSTOP stops the command, SIGCONT resumes it and SIGTRAP has its usual effect. A stopped process appears in `ps` as `t` (traced) rather than `T`.

## Where passes are shared

`stoop run` and `stoop sh` choose by the first line that matches:

| Setting | Result |
|---|---|
| `STOOP_PASS_MODE=off` | No sharing. |
| `STOOP_PASS_MODE=on` with `STOOP_PASS` | Use the relay socket named by `STOOP_PASS`. The Action sets this for itself. |
| `STOOP_PASS_URL` | Start a plaintext relay to a customer-run pass service. Stoop-operated origins are refused. |
| None of these, in CI | Stoop's hosted pass service (public beta), sealed with `STOOP_SECRET_KEY` or, for a public project without one, a key Stoop holds. |

The hosted service is in public beta, and a project it does not admit uses the local store. A public project needs no secret: the service holds its key, so Stoop can read its logs and outputs. A private project's passes are decrypted only by its `STOOP_SECRET_KEY`; without one Stoop shares nothing through the hosted service, says why once and records locally. The service limits each project to 1 GiB of uploads over ten UTC dates and 10 requests per second, with a daily ceiling across all projects. A refused or unreachable service never changes a command's exit status: Stoop prints one reason for the job and records locally. Source builds have no hosted origin and report it as unavailable.

`stoop ci key` prints a new key. For a private project, save it as a CI secret, for example `stoop ci key | gh secret set STOOP_SECRET_KEY`. Losing it makes earlier encrypted passes unreadable. Setups for GitHub Actions, GitLab CI, CircleCI and Buildkite are in the [CI recipes](https://stoop.build/docs/ci.html).

The first `stoop run` or `stoop sh` in a job starts the relay. After a command, Stoop waits up to 30 seconds for the service to confirm its pass; the GitHub Action moves that wait to its post step. The relay exits after 5 minutes with no Stoop command running. The job's directory is `RUNNER_TEMP`, then `STOOP_JOB_TEMP`, then an owner-only directory under `TMPDIR` or `/tmp` named for the job. `stoop relay start`, `flush` and `stop` remain for manual use; `start` without `--url` means the hosted service.

In a parallel job, where `CI_NODE_TOTAL`, `CIRCLE_NODE_TOTAL` or `BUILDKITE_PARALLEL_JOB_COUNT` is above 1, the shard index and total are part of the command key. An explicit `STOOP_MATRIX` takes their place.

GitHub jobs need `id-token: write`, and GitLab jobs supply their ID token in `STOOP_PASS_TOKEN`. Stoop requests CircleCI and Buildkite tokens from `circleci` and `buildkite-agent`. A forked pull request or merge request does not share. The hosted service cannot detect a Buildkite fork, so keep **Allow builds from third-party forked repositories** off, Buildkite's default, and **Prefix third-party fork branch names** on. The GitLab include at `https://stoop.build/ci/gitlab-v1.yml` changes only in compatible ways.

## Sharing proofs across refs

The GitHub Action shares successful commands between runs of the same repository through workflow artifacts (see the [CI recipes](https://stoop.build/docs/ci.html#relay)). The publishing branch, workflow and job are not command inputs unless the command depends on their names. The receiver compares the actual invocation and proof, including the working directory, matrix, observed reads, environment, probes and required results. No minimum duration applies.

On Linux a command in an overlay PID namespace can finish early if another run publishes a matching pass. The launcher only stops its own command, before any observed mutation or forwarded output. A command that could consume stdin or another inherited stream finishes normally, as do forced runs and unsupported launchers. The receiver checks the pass again after it confirms teardown, restores required outputs and replays the log. The ledger records `exited-early` separately from `skipped`. Keep commands with external side effects outside stoop.

Other integrations can use the same commands:

- `stoop store pack --store DIR --into NEW_DIR [--key KEY --proof DIGEST] [--outputs-store DIR] [--max-bytes N]` copies proofs and their log and output bundles into a new directory. With `--key` and `--proof` it selects only that command's result and requires every named bundle. The capture guard checks the proof text and paths. The bulk form also includes proofs whose bundles are unavailable, and reports how many it left out. An explicit `--min-seconds N` filters a manual export only. Unix only.
- `stoop store merge --store DIR --from PACKED_DIR [--key KEY]` merges the proofs under `PACKED_DIR/proofs`, newest first per key. With `--key` it reads only that command's file and requires exactly one proof. That candidate gets a slot for validation even if the local history is full. An existing refusal still wins.

Bundles are read through the proof store they were recorded with: the outputs store belongs to one proof store, and a packed copy is another. Every digest is verified when a bundle is written and again when the Action's outputs relay hands it to the CLI.

## Signed local passes

A developer with push access can record a CI leg on their own machine and publish it, so `stoop plan --ci` can omit that leg. There is nothing to configure:

```sh
stoop pass record --all --publish          # every leg CI plans
stoop pass record test/unit --publish      # one leg, from HEAD in a clean clone
stoop pass record test/unit --limit 5m     # stop a leg that runs longer; publishes nothing for it
stoop pass status
```

The repository needs one thing: a `stoop plan --ci` step in one workflow, with the managed pass relay (the action's `shared-passes: managed`). Its plan publishes, from a default-branch run, the recipient records are encrypted to and the names of the runners' variables. Until one has run, `record` says so.

Stoop works the rest out:

- **Legs and commands** come from the workflow and its matrix files. `record` runs the plan job's steps that write those files.
- **Install** is the frozen install of the package manager the leg's job runs.
- **Tool versions** come from the job's setup actions with an exact version (or their named version file, or `packageManager` for pnpm), or a setup script that checks the installed version and adds its folder to `PATH`. Your machine must print the same versions during preflight.
- **The signing key** is created on first use and travels in the record.

`record` runs the leg's commands in a clean clone of the committed tree with only the job's declared environment and the variables every GitHub runner gives the job (`CI`, `GITHUB_ACTIONS`, `GITHUB_REPOSITORY`, `GITHUB_JOB`, `RUNNER_OS` and the like), then applies the planner's own checks and prints whether CI would skip it. A failed or ambiguous portable launch invalidates the signer's earlier passes for that command; it does not establish that the command itself failed. Records are refs under `refs/stoop-passes/`, pushed with your normal Git access, encrypted to the repository's CI and signed with your key.

The inventory, the install and the tool version checks run code from your branch, so they run isolated: with none of your environment, a scratch `HOME`, no reading of your home folder or checkouts, no keychain or agent sockets, and writes only to the clone and its scratch folders (`sandbox-exec` on macOS, Landlock on Linux; recording refuses where neither applies). Tools installed under your home folder are found through `PATH`: put their real `bin` folders there, not version manager shims. A package registry that needs credentials from your home folder cannot be reached. A recording for another platform is confined the same way; one for your own platform is not, so record only branches you would run.

### Who is trusted

A record counts because publishing its ref takes push access: people with write access or more, their tokens and deploy keys with write access, and any GitHub App or workflow `GITHUB_TOKEN` with `contents: write`. Git does not record who pushed a ref, so stoop cannot tell these apart; give workflows `contents: read` by default. Forks and fork pull requests cannot push, and the plan opens no record for them, `pull_request_target` or `workflow_run`. A signature proves a record is unchanged and ties a signer's failure to that signer's passes, not that the run was honest.

### What a pass must match

A pass counts when its signature and encryption match, its job environment and command match what CI would run, every file it read is unchanged, its preflight tool versions match the versions inferred from the job, and it recorded no environment name the job does not declare (apart from where things live, such as `PATH` and `HOME`). It is also refused where the runner may differ:

- The command, or a file it read, names a variable only the runner has: the event, ref, run and commit variables, `GITHUB_WORKSPACE` (except as `$GITHUB_WORKSPACE/path` in the command, which names a checkout file), anything else set where the plan runs or written to `GITHUB_ENV` by setup, or a declared value the recording could not resolve. A command that reads the whole environment is refused too.
- The recording took more than half of the step's or job's `timeout-minutes`.

The branch, event and person do not matter, and no event forces a full run: scheduled runs reuse passes like any other. A pass expires after three days, which guards commands that read the clock.

### Passes from another platform

A macOS pass can skip a Linux leg only when it passes these checks:

- The job's steps state every tool version, and no step changes `PATH` in a way stoop cannot read.
- The command and the files it read do not ask which platform they run on (`process.platform`, `process.arch`, `os.platform(`, `sys.platform`, `runtime.GOOS`, `uname`, `OSTYPE` and the like).
- The recording ran under `sandbox-exec`: no network beyond loopback, no program outside the job's tools, the repository and the usual shell utilities, and a file name must match byte for byte, as on Linux.
- It reads no native package binary other than an esbuild or rollup build whose observed bytes match a tarball verified against the committed pnpm lockfile. Stoop also checks for the target platform's matching package in the lockfile.
- The command uses no `--allow-network`, probes or declared outputs.

These checks do not prove platform independence. The overlay does not observe which executables outside the checkout actually ran. A preflight version may describe a different executable from the one the command selects, and a later setup step can shadow a tool pinned by an override. The native package checks do not prove a filtered install selects the target package, that a later step leaves that package unchanged, or that another process cannot change a file while it is being hashed. Stoop also cannot see platform branches inside dependencies, a command that tolerates a denied program (`tool || true`), BSD and GNU differences, bash versions or reads outside the repository. Run a command in CI when those differences can affect its result.

`STOOP_PORTABLE` is how the recorder turns these guards on; it names a file listing the allowed executables, plus `read` and `write` lines that confine the command's files and a `report` line. If sandbox preflight fails, the command does not run and no failure is published. A sandbox failure after preflight cannot yet be distinguished from a command failure.

### Overrides

`.stoop-passes.toml` is optional, and only `version = 1` is required in it. The planner reads it from the default branch only, so a pull request cannot widen it or remove it.

```toml
version = 1
workflow = ".github/workflows/ci.yml"   # count passes only for this workflow
max_age = "12h"                          # 1h to 7d
runner_variables = ["JAVA_HOME"]         # runners set these where the plan step cannot see

[signers.ana]                            # only listed keys count; an empty [signers] turns passes off
key = "ed25519:..."
legs = ["test/*"]                        # job/leg; a trailing * matches a prefix

[prepare]                                # instead of the inferred inventory and install
inventory = [["node", "scripts/legs.mjs", "--out", "ci-plan"]]
setup = [["pnpm", "install", "--frozen-lockfile"]]

[native]                                 # more native packages a portable recording may read
"@swc/core-darwin-arm64" = ["1.7.0"]

[tools.ruby]                             # a tool stoop does not know
version = ["ruby", "--version"]
expect = "ruby 3.3.0"
pin = "run:..."                          # or a setup action; the refusal prints the hash

[portable."test/unit"]                   # vouch that this command is platform independent
run = "node --test test/unit.mjs"        # the exact command; a changed command is inferred again
tools = ["ruby"]
host_tools = ["awk"]                     # more programs it may start
reason = "node:test over repository files"
```

`recipient = "x25519:..."` pins the recipient instead of taking the one CI publishes.

`stoop ci verify` accepts a skipped leg with exactly one of a prior job's log or a signed pass.

## Building and running on Windows

Windows source builds use a built-in SMB server and need build 26100 or later. There is no Windows release binary yet; [issue #320](https://github.com/jwaldrip/stoop/issues/320) tracks native paths that can bypass the mapped drive. On an older build, or when a mount refuses cleanly before the command starts, the command runs once without a proof and returns its own exit status. If a launch or teardown failure leaves command start or cleanup uncertain, stoop does not retry and can return 1 without a proof. Run `stoop doctor` to check the host.

There is no Windows installer yet: build it with `cargo build --release`. On Windows, `stoop mcp`, `stoop plan` and `--status-fd` are not available, and `stoop sh` needs Git for Windows' `bash` on `PATH`: it skips the WSL launcher in System32 when it finds another `bash.exe` on an absolute `PATH` entry, and uses the bare name otherwise, which Windows can resolve to that launcher.

## Wrapper status protocol

On Unix, `stoop run --status-fd N -- command ...` writes JSON lines to an inherited writable descriptor numbered 3 or higher. Use a private pipe inaccessible to the command, drain it concurrently, and preserve the complete stream through EOF. Close all aliases visible to the child. Close-on-exec prevents direct inheritance, but does not protect a reachable file or another process's descriptor from same-user access. Windows does not support this option.

`{"event":"launched"}` precedes an attempt to start the command; it can also precede a failed spawn. A final `event: "result"` object contains `decision` (`ran`, `skipped`, `refused`, or `error`), `how`, `key`, `traced`, `exit`, and `started`. A restore can add `restored` with `entries` and `bytes`. `started` means the launch event was written, not that spawn succeeded. A command exiting 2 reports `exit: 2` and `started: true`. Exit status semantics are unchanged. `how` is recorded, unrecorded, failed, untraced, skipped, or refused. The key can be empty or null when no proof was selected. The `traced` field reflects the recording disposition and can misclassify unrecorded plain runs and diagnostics.

After stoop exits and the complete, intact stream has been read, a wrapper may retry only on a trusted `result` with `decision: "refused"` and `retry_safe: true`, with no launch event. Empty, malformed, truncated, or inaccessible streams are unknown and never authorize a retry. A launch without a result is also unknown, including when panic recovery replaces stoop with the command and exits normally. A skipped result is success and must not be rerun. The retry guarantee concerns the wrapped command and output restoration; helpers and metrics can have side effects.

| Path | Status and command |
|---|---|
| Unknown option, invalid `STOOP_PASS_ENV`, or refused descriptor | No line; command not started |
| Invalid hook syntax detected during preflight | Refused result with `retry_safe: true`; command not started |
| Other hook refusal, invalid restore or store route | Error result; no automatic retry |
| Unusable proof store | May run without recording; launch event before command |
| Expanded or ambiguous hook shapes | Runs the recovered full form or the typed argv; launch event before command |
| `STOOP_OFF`, or a clean pre-mount overlay refusal | Launch event before command, then result |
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

## Legacy changed placeholders

Existing commands can still use a quoted placeholder:

```sh
stoop run -- npx jest '{changed:*.test.ts}'
```

On a miss, stoop removes the placeholder and its owning option before running the full command. The environment spelling `'$STOOP_CHANGED'` is also accepted. An unchanged command can skip through its whole-command proof. Legacy `.stoop.toml` unit settings produce a warning; option arity declarations still guide placeholder removal. Use `--literal` to pass a placeholder as ordinary text.

## Inputs and blind spots

Stoop scans the command's own inputs for environment names. On the overlay, listing a file or inspecting its metadata does not supply environment names. Adding a variable later uses the same set of reads. A name found only in a new version of an input is a file change, not evidence of a previous environment dependency. CI metadata, including `CI` and provider variables, and `STOOP_*` controls are omitted by default, even when named in commands or read files.

`HOSTNAME` counts as CI metadata when `CI` or a recognized runner marker is present. Outside CI, it follows ordinary relevance rules. Use `--env HOSTNAME` if the command depends on the runner name.

Another process can change the repository during a run without that change being observed. If a file differs from what an earlier recorded run of the same step read, but keeps its size and whole-second modification time, stoop refuses a new proof. The check needs the earlier proof and witness in the same store. [Read the limits](https://stoop.build/docs/blind-spots.html#metadata).

Environment relevance is a heuristic, not complete observation of `getenv`. Dynamically assembled, encoded or compressed names can be missed, leaving stale output on a skip. Use `--env NAME` or `STOOP_ENV` to count a specific dependency, including `GITHUB_SHA` when writing it into output or `GITHUB_EVENT_PATH` when consuming the event payload. When the latter counts, stoop also checks the payload content. `--enable-ci-env` or `STOOP_ENABLE_CI_ENV=1` restores ordinary relevance for CI metadata and `STOOP_*` controls; it does not force every name to count. The switch defaults to false for `run`, `sh` and `explain`. Changing this policy may require a fresh proof.

`STOOP_ENV_COUNT_ALL=1` counts unnamed ordinary variables but does not bypass the default CI and `STOOP_*` omission. `STOOP_ENV_SCAN_ALL` is accepted but does nothing. An incomplete applicable scan counts conservatively within the policy. Recognized environment dumps and changed-unit hooks also respect it. `--env-mention-ignore PATTERN` (`STOOP_ENV_MENTION_IGNORE`) skips matching input files in the name and dump scan: the files stay inputs, only their text is not read for names, and the pattern set is part of the proof. Writes to inherited GitHub Actions file-command paths refuse recording.

Hook-injected `STOOP_CHANGED*` and `STOOP_UNITS` remain command data. Shell expansion before stoop runs can change the command arguments, and directly tracked files remain inputs. Stoop settings and CI side-effect checks still apply. An explicit `--ignore-env` remains an exemption chosen by the caller.


Decision diagnostics print changed paths by default. Paths can contain sensitive data. Set `STOOP_REDACT_PATHS=1` to show input and output categories without their paths. Environment values are never printed in environment-change diagnostics.

The script can change after the post-admission witness and before Bash opens it, including while lookup and probes run. Ledger and summary trust the configured `RUNNER_TEMP` route supplied by the runner. If `stoop/` already existed, marker survival across a machine crash is not guaranteed; a crashed runner ends the job. A test-only injected panic can occur before the restore veto; no stock-release trigger for that interval is known. Fault-injection exclusion applies to the stock release profile and published binaries; a custom release build with debug assertions can enable it.

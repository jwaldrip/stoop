# Working in this repository

## Landing a pull request

- Merge commits only: `gh pr merge <n> --merge --match-head-commit <sha>`. No squash, no rebase, no force-push.
- A pull request is a draft while work is in progress. macOS jobs do not run on drafts: this repository gets one or two macOS runners at a time, and a full macOS round is about 15 jobs.
- A job skipped on a draft shows as passing. `main` has no required checks, so nothing stops a merge right after `gh pr ready`. After marking a pull request ready, merge only when every macOS check has concluded `success` in a run created after the ready event. Check by name:

  ```sh
  gh api "repos/jwaldrip/stoop/commits/<sha>/check-runs?per_page=100" --paginate \
    --jq '.check_runs[] | "\(.status)\t\(.conclusion // "-")\t\(.name)\t\(.started_at // "-")"'
  ```

  The macOS checks are: `Action (macos-latest)`, `Build aarch64-apple-darwin`, `Build x86_64-apple-darwin`, `CPython unprivileged diagnostic`, `Core recording (macOS DTrace)`, `DTrace tracing (macos-15-intel)`, `DTrace tracing (macos-latest)`, `Node on macOS DTrace`, `Node unprivileged diagnostic`, `Overlay proof (macos-15-intel)`, `Overlay proof (macos-latest)`, `Traced Node budget (macos-latest)`, `budget (macos-latest)`, `build and unit tests (macOS, untraced)`, `macos`. Path filters can leave some of them out of a given pull request; a check that is absent is different from one that was skipped on the draft.
- Several pull requests that are ready together land through one integration branch, so the macOS round is paid once. Each of them shows as merged when the integration pull request merges.
- Before merging, the tree that was tested must be the tree the merge produces: `git merge-tree --write-tree origin/main <sha>` equals `git rev-parse <sha>^{tree}`, or the difference is files no check on the pull request reads.

## Tests

- `stoop` is a binary crate: `cargo test --locked --bin stoop <filter>`.
- Do not mount the overlay on a developer Mac. Linux overlay tests run in CI.
- The Linux overlay regression job in `.github/workflows/overlay-cli.yml` sets `STOOP_OBSERVER=overlay` for selected tests. The variable selects the observer for child `stoop` runs unless a test explicitly selects one. Until the flip, `auto` uses the tracer on Linux. On macOS, `auto` runs without a proof unless `STOOP_MACOS_TRACE=dtrace` is set. Tests specific to ptrace or DTrace must select the observer they exercise.
- `shims/COVERAGE.md` records two source fingerprints that `tests/shim_coverage.rs` recomputes. A merge conflict there is the fingerprint lines only; recompute them on the merged tree.

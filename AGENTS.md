# Working in this repository

## Landing a pull request

- Merge commits only: `gh pr merge <n> --merge --match-head-commit <sha>`. No squash, no rebase, no force-push.
- A pull request is a draft while work is in progress. macOS jobs do not run on drafts: this repository gets one or two macOS runners at a time, and a full macOS round is about 15 jobs.
- A job skipped on a draft shows as passing. `main` has no required checks, so nothing stops a merge right after `gh pr ready`. After marking a pull request ready, merge only when every macOS check has concluded `success` in a run created after the ready event. Check by name:

  ```sh
  gh api "repos/jwaldrip/stoop/commits/<sha>/check-runs?per_page=100" --paginate \
    --jq '.check_runs[] | "\(.status)\t\(.conclusion // "-")\t\(.name)\t\(.started_at // "-")"'
  ```

  Use this listing rather than a fixed set of names: path filters and workflow changes affect which macOS checks exist. A check absent from the pull request differs from one skipped while it was a draft.
- Several pull requests that are ready together land through one integration branch, so the macOS round is paid once. Each of them shows as merged when the integration pull request merges.
- Before merging, the tree that was tested must be the tree the merge produces: `git merge-tree --write-tree origin/main <sha>` equals `git rev-parse <sha>^{tree}`, or the difference is files no check on the pull request reads.

## Tests

- `stoop` is a binary crate: `cargo test --locked --bin stoop <filter>`.
- Do not mount the overlay on a developer Mac. Linux overlay tests run in CI.
- `auto` and `overlay` both select the overlay. The Linux overlay regression workflow uses `STOOP_OVERLAY_TIERS` to select the frontend under test.
- Integration tests pipe stdout and stderr, so log capture and replay are enabled: a skip of a command that prints replays what it printed. Assert a skip by its stderr line or a counter. A test about another mechanism sets `STOOP_NO_OUTPUTS=1` so its runs keep and replay no log; a test about what a skip prints asserts the replayed bytes.

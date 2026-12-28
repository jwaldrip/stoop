# Signed container checks

Run `cargo test --locked --test check_e2e native_container -- --ignored --nocapture` on an Apple silicon Mac with Apple container or on an arm64 Linux runner with Docker. The test uses a temporary Git remote and a throwaway key. It runs `stoop check run build --publish` on a committed tree, then `stoop check plan build --trust main --into result --format json` in a fresh checkout with no signing key. Expect `skip=true`, the original log and the declared file under `result`. A changed tree must print `skip=false`. No runner should start for an accepted check. The Linux integration workflow checks that decision against the job result.

# Stoop CI setup

Run `stoop ci setup` in a GitHub Actions repository. Review the proposed changes and the job and shard keys, then run `stoop ci setup --write` and `stoop ci setup --check`. A second write must leave the workflows unchanged. The same command in the same shard keeps its key across runs and branches. Different shards get distinct keys without naming each command by hand.

Run `cargo test --locked --test ci_setup_e2e` for the setup path and `cargo test --locked --test ci_plan_e2e` on Linux for prelaunch decisions. On GitHub, compare the planned jobs to the job list for the same attempt. A managed plan must omit a verified unchanged check before runner allocation with zero historical GitHub job-log requests. It reads encrypted job receipts in batches and still checks GitHub's job results. The summary links the recording job or, for a verified replay, the replay job and original run. A changed input, missing receipt, unresolved later outcome or missing pass keeps the check in the run. Peer planning still requires the job log. A required verdict must never turn an unaccounted omission into a pass.

# Stoop CI setup

Run `stoop ci setup` in a GitHub Actions repository. Review the proposed changes and the job and shard keys, then run `stoop ci setup --write` and `stoop ci setup --check`. A second write must leave the workflows unchanged. The same command in the same shard keeps its key across runs and branches. Different shards get distinct keys without naming each command by hand.

Run `cargo test --locked --test ci_setup_e2e` for the CLI path. On GitHub, compare the planned jobs to the job list for that same run. A verified successful check with unchanged inputs and an available log can be omitted before runner allocation. The summary links the recording job's log or, for a verified managed replay, the replay log and original run. A changed input, missing proof or unavailable log must keep the check in the run. A required verdict must never turn an unaccounted omission into a pass.

#!/usr/bin/env bash
set -uo pipefail

exe=${1:?test executable required}
test_name=overlapping_shell_blocks_the_active_publish_before_either_finishes
failed=0
for tier in nfs-sudo fuse-sudo; do
  log="$RUNNER_TEMP/overlap-$tier-fixed.log"
  printf '\n=== %s fixed test ===\n' "$tier"
  rc=0
  env -u STOOP_FUSE_ZERO_CACHE STOOP_OBSERVER=overlay STOOP_OVERLAY_TIERS="$tier" STOOP_DEBUG=1 \
    timeout --kill-after=10 180 "$exe" "$test_name" --exact --nocapture >"$log" 2>&1 || rc=$?
  cat "$log"
  printf '=== %s fixed exit=%s ===\n' "$tier" "$rc"
  if ((rc != 0)); then failed=1; fi
done
exit "$failed"

#!/usr/bin/env bash
set -uo pipefail

exe=${1:?test executable required}
seconds=${STOOP_PROBE_TIMEOUT:-180}
test_name=overlapping_shell_blocks_the_active_publish_before_either_finishes

probe() {
  local tier=$1 log="$RUNNER_TEMP/overlap-$1.log" pid result=0 timed_out=0
  printf '\n=== %s: starting overlap test ===\n' "$tier"
  STOOP_OBSERVER=overlay STOOP_OVERLAY_TIERS="$tier" STOOP_DEBUG=1 \
    setsid "$exe" "$test_name" --exact --nocapture >"$log" 2>&1 &
  pid=$!
  for ((i=0; i<seconds; i++)); do
    if ! kill -0 "$pid" 2>/dev/null; then break; fi
    sleep 1
  done
  if kill -0 "$pid" 2>/dev/null; then
    timed_out=1
    printf '\n=== %s: timed out after %s s, captured test stdout and stderr ===\n' "$tier" "$seconds"
    cat "$log"
    printf '\n=== %s: process table ===\n' "$tier"
    ps -eo pid,ppid,pgid,stat,etime,args | awk 'NR == 1 || /stoop|journal_secur/ {print}'
    printf '\n=== %s: FUSE mounts ===\n' "$tier"
    awk '/fuse/ {print}' /proc/mounts
    printf '\n=== %s: process wait channels, stacks and descriptors ===\n' "$tier"
    for process in $(ps -eo pid=,comm= | awk '$2 ~ /^stoop/ || $2 ~ /^journal_secur/ {print $1}'); do
      printf '\n--- pid %s ---\n' "$process"
      sudo cat "/proc/$process/stack" 2>&1 || cat "/proc/$process/wchan" 2>&1 || true
      sudo ls -l "/proc/$process/fd" 2>&1 || true
    done
    kill -TERM -- "-$pid" 2>/dev/null || true
    sleep 2
    kill -KILL -- "-$pid" 2>/dev/null || true
  fi
  wait "$pid" || result=$?
  if (( timed_out )); then return 124; fi
  printf '\n=== %s: captured test stdout and stderr ===\n' "$tier"
  cat "$log"
  printf '=== %s: exit %s ===\n' "$tier" "$result"
  return "$result"
}

# Run the control first so a hung FUSE namespace cannot affect it.
probe nfs-sudo
nfs=$?
probe fuse-sudo
fuse=$?
printf '\ncontrol nfs-sudo=%s fuse-sudo=%s\n' "$nfs" "$fuse"
(( nfs == 0 && fuse == 0 ))

#!/usr/bin/env bash
set -uo pipefail

exe=${1:?test executable required}
seconds=${STOOP_PROBE_TIMEOUT:-180}
test_name=overlapping_shell_blocks_the_active_publish_before_either_finishes

probe() {
  local tier=$1 zero=$2 observe=$3 label="$1-zero-$2-observe-$3" log="$RUNNER_TEMP/overlap-$1-zero-$2-observe-$3.log" pid result=0 timed_out=0 fixture
  printf '\n=== %s: starting overlap test ===\n' "$label"
  STOOP_OBSERVER=overlay STOOP_OVERLAY_TIERS="$tier" STOOP_DEBUG=1 STOOP_FUSE_ZERO_CACHE="$zero" STOOP_PROBE_OBSERVE_SIBLING="$observe" \
    setsid "$exe" "$test_name" --exact --nocapture >"$log" 2>&1 &
  pid=$!
  for ((i=0; i<seconds; i++)); do
    if ! kill -0 "$pid" 2>/dev/null; then break; fi
    sleep 1
  done
  if kill -0 "$pid" 2>/dev/null; then
    timed_out=1
    printf '\n=== %s: timed out after %s s, captured test stdout and stderr ===\n' "$label" "$seconds"
    cat "$log"
    fixture=$(awk '/^overlap probe fixture: / {print $NF; exit}' "$log")
    printf '\n=== %s: host-side marker state ===\n' "$label"
    for marker in first-ready first-go second-ran runner/stoop/journal.blocked; do
      stat -c '%n: %F %s bytes' "$fixture/$marker" 2>&1 || true
    done
    printf '\n=== %s: process table ===\n' "$label"
    ps -eo pid,ppid,pgid,stat,etime,args | awk 'NR == 1 || /stoop|journal_secur/ {print}'
    printf '\n=== %s: FUSE mounts ===\n' "$label"
    awk '/fuse/ {print}' /proc/mounts
    printf '\n=== %s: process wait channels, stacks and descriptors ===\n' "$label"
    for process in $(ps -eo pid=,comm= | awk '$2 ~ /^stoop/ || $2 ~ /^journal_secur/ {print $1}'); do
      printf '\n--- pid %s ---\n' "$process"
      sudo cat "/proc/$process/stack" 2>&1 || cat "/proc/$process/wchan" 2>&1 || true
      sudo ls -l "/proc/$process/fd" 2>&1 || true
      sudo cat "/proc/$process/mountinfo" 2>/dev/null | awk '/fuse/ {print}' || true
    done
    kill -TERM -- "-$pid" 2>/dev/null || true
    sleep 2
    kill -KILL -- "-$pid" 2>/dev/null || true
  fi
  wait "$pid" || result=$?
  if (( timed_out )); then return 124; fi
  printf '\n=== %s: captured test stdout and stderr ===\n' "$label"
  cat "$log"
  printf '=== %s: exit %s ===\n' "$label" "$result"
  return "$result"
}

# Run the controls and sibling-visibility measurements before the potentially hung case.
probe nfs-sudo 0 0
nfs=$?
probe fuse-sudo 1 0
zero=$?
probe nfs-sudo 0 1
nfs_observe=$?
probe fuse-sudo 0 1
fuse_observe=$?
probe fuse-sudo 0 0
fuse=$?
printf '\ncontrol nfs=%s fuse-zero=%s nfs-observe=%s fuse-observe=%s fuse-cached=%s\n' "$nfs" "$zero" "$nfs_observe" "$fuse_observe" "$fuse"
(( nfs == 0 && zero == 0 && nfs_observe == 0 && fuse_observe == 0 && fuse == 0 ))

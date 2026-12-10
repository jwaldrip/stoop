#!/usr/bin/env bash
# Runs a test command under a watchdog (issue #336).
#
# A macOS test run once sat for 40 minutes, could not be cancelled, and lost its
# log when it was force-cancelled. If the command is still running after the
# limit, this prints the end of its output, the related processes and the mount
# table, removes overlay mounts that appeared during the run (a process blocked
# on a dead mount cannot be killed until the mount is gone), stops the command
# and exits 124. The job then ends by itself and keeps its log.
#
# usage: TEST_WATCHDOG_SECONDS=1800 scripts/test-watchdog.sh <command> [args...]
set -u
set -m

limit="${TEST_WATCHDOG_SECONDS:-1800}"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/test-watchdog.XXXXXX")"
log="$scratch/log"
: > "$log"

# stoop's macOS overlay mounts come from "<...>/stoop-<hex>/nfs>:<export>".
overlay_mounts() {
  mount | awk '/stoop-[0-9a-f]+\/nfs>:/ {print $3}' | sort
}
overlay_mounts > "$scratch/mounts-before"

{
  "$@" 2>&1
  echo "$?" > "$scratch/status"
} | tee "$log" &
tee_pid=$!
group="$(ps -o pgid= -p "$tee_pid" | tr -d ' ')"

(
  sleep "$limit"
  : > "$scratch/fired"
  echo "WATCHDOG: still running after $limit seconds: $*"
  echo "--- last 60 lines of output"
  tail -n 60 "$log"
  echo "--- processes"
  ps -axo pid,ppid,pgid,stat,etime,command |
    grep -E 'stoop|cargo|deps/|umount|mount_nfs|diskutil' | grep -v grep
  echo "--- mounts"
  mount
  overlay_mounts | comm -13 "$scratch/mounts-before" - | while read -r point; do
    echo "--- removing the overlay mount this run left at $point"
    /usr/sbin/diskutil unmount force "$point" || /sbin/umount -f "$point"
  done
  echo "--- stopping the command"
  kill -KILL -- "-$group" 2>/dev/null
  echo "WATCHDOG: done"
) &
watchdog_pid=$!

wait "$tee_pid"
if [ -e "$scratch/fired" ]; then
  # Let the watchdog finish printing before the step ends.
  wait "$watchdog_pid"
  status=124
else
  # Disowned first, so stopping it prints no job notice into a normal run's output.
  disown "$watchdog_pid" 2>/dev/null
  kill -KILL -- "-$watchdog_pid" 2>/dev/null
  status="$(cat "$scratch/status" 2>/dev/null || echo 1)"
fi
rm -rf "$scratch"
exit "$status"

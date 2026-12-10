#!/usr/bin/env bash
# Review probe for the overlay launcher (S3 review items 1 to 4).
#
# Usage: overlay-review-launch.sh <stoop-binary> <tier>
#   tier: fuse-userns, fuse-sudo, nfs-sudo or fuse-host on Linux; macos on macOS.
#
# Each case prints PASS <case>, FAIL <case> <reason>, or N/A <case> <reason>. INFO
# lines carry evidence that is not a verdict. Every case has a control that must pass
# on the same build, so a green case cannot come from a harness that never runs the
# command or never reuses a proof. A case whose first run neither recorded nor
# refused for a stated reason reports N/A: reuse cannot be observed there.
# The exit status is nonzero when any case fails.
set -u
umask 022

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <stoop-binary> <tier>" >&2
  exit 2
fi
BIN="$1"
TIER="$2"
case "$TIER" in
  fuse-userns | fuse-sudo | nfs-sudo | fuse-host | macos) ;;
  *)
    echo "unknown tier: $TIER" >&2
    exit 2
    ;;
esac
if command -v timeout >/dev/null 2>&1; then
  TIMEOUT="$(command -v timeout)"
elif command -v gtimeout >/dev/null 2>&1; then
  TIMEOUT="$(command -v gtimeout)"
else
  echo "FAIL harness no timeout command; install coreutils" >&2
  exit 2
fi
# The probe and the commands it runs resolve names through PATH. A host-wide mount
# left on a PATH directory (a tool root) would break those lookups, so the whole run
# uses system directories only. The observed view then holds the checkout alone.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH

T="$(mktemp -d "${RUNNER_TEMP:-/tmp}/overlay-review-launch.XXXXXX")"
TIERS="$TIER"
EXTRA=
W=
S=
D=
CASE=
case_failed=0
failed=0

# The EXIT trap invokes this function.
# shellcheck disable=SC2329
cleanup() {
  pkill -KILL -f "$T" 2>/dev/null || true
  settle 10
  rm -rf -- "$T" 2>/dev/null || true
}
trap cleanup EXIT

# A host-wide FUSE mount outlives a killed run until its guard tears it down. Wait for
# the mounts to go before the next case. Mounts still present after the limit are
# unmounted, so the next case starts clean.
settle() {
  local limit="${1:-60}" waited=0 mounts mount
  [ -r /proc/self/mountinfo ] || return 0
  while true; do
    mounts="$(awk '$0 ~ / - fuse\.stoop / { print $5 }' /proc/self/mountinfo)"
    [ -n "$mounts" ] || return 0
    if [ "$waited" -ge "$limit" ]; then
      while read -r mount; do
        fusermount3 -uz "$mount" 2>/dev/null || umount -l "$mount" 2>/dev/null || true
      done <<< "$mounts"
      sleep 2
      return 0
    fi
    sleep 1
    waited=$((waited + 1))
  done
}

begin() {
  CASE="$1"
  case_failed=0
  EXTRA=
  settle 60
  D="$T/$CASE"
  W="$D/work"
  S="$D/store"
  mkdir -p "$W" "$S"
}

fail() {
  if [ "$case_failed" -eq 0 ]; then
    echo "FAIL $CASE $*"
  fi
  case_failed=1
  failed=1
}

finish() {
  if [ "$case_failed" -eq 0 ]; then
    echo "PASS $CASE"
  fi
}

not_applicable() {
  echo "N/A $1 $2"
}

info() {
  echo "INFO $CASE $*"
}

has() {
  grep -Eq -- "$2" "$1" 2>/dev/null
}

evidence() {
  tail -n 4 "$1" 2>/dev/null | sed 's/^/    /'
}

# The state of a first run: recorded, refused (with a stated reason) or other.
first_state() {
  if has "$1" '^stoop: recorded '; then
    echo recorded
  elif has "$1" '^stoop: not recorded: |^stoop: not traced .*running without a proof'; then
    echo refused
  else
    echo other
  fi
}

# run_stoop <stderr file> <limit seconds> <shell command>
# Standard streams come from the caller, so a redirection on the call reaches the
# stoop process the way a redirection in a runner step does. The timeout wrapper
# stays outside the checkout: the macOS overlay refuses to mount over a folder that a
# process other than stoop is working in, so the shell enters the checkout only to
# exec stoop, which is then the only process there.
run_stoop() {
  local err="$1" limit="$2" script="$3"
  local debug="STOOP_DEBUG=1"
  [ "${NO_DEBUG:-0}" = 1 ] && debug="-u STOOP_DEBUG"
  # shellcheck disable=SC2086
  (cd "$D" && "$TIMEOUT" -k 5 "$limit" env -u STOOP_OFF -u STOOP_FULL $debug \
    STOOP_OVERLAY_TIERS="$TIERS" $EXTRA /bin/sh -c 'cd "$1" && shift && exec "$@"' sh "$W" \
    "$BIN" run --root "$W" --store "$S" --observer overlay --key review -- /bin/sh -c "$script") 2>"$err"
}

# run_argv <stderr file> <limit seconds> <start directory> <command> [arguments]
# Runs the command directly, without a shell, so a missing or unrunnable program
# reaches the launcher as the program's own failure.
run_argv() {
  local err="$1" limit="$2" start="$3"
  shift 3
  # shellcheck disable=SC2086
  (cd "$start" && "$TIMEOUT" -k 5 "$limit" env -u STOOP_OFF -u STOOP_FULL STOOP_DEBUG=1 \
    STOOP_OVERLAY_TIERS="$TIERS" $EXTRA "$BIN" run --root "$W" --store "$S" --observer overlay --key review -- "$@") 2>"$err"
}

# plain_run <stderr file> <start directory> <command> [arguments]
# The released behaviour without the overlay: STOOP_OFF runs the command unobserved.
plain_run() {
  local err="$1" start="$2"
  shift 2
  (cd "$start" && "$TIMEOUT" -k 5 45 env -u STOOP_OVERLAY_TIERS -u STOOP_FULL STOOP_OFF=1 STOOP_DEBUG=1 \
    "$BIN" run --root "$W" --store "$S" --key review -- "$@") 2>"$err"
}

linux_helper_tier() {
  case "$TIER" in
    fuse-userns | fuse-sudo | nfs-sudo) return 0 ;;
    *) return 1 ;;
  esac
}

# Item 2 (F10, E8) and the inherited descriptor family. A file or directory opened
# before the overlay mounts is read or written around it, so the proof must account
# for it. Each case changes the file behind the descriptor and expects the new
# content, which only holds if the proof does not skip.

inherited_stdin() {
  begin inherited-stdin-config-change
  printf 'one\n' > "$W/config"
  run_stoop "$D/first.err" 120 'cat > result' < "$W/config"
  if [ "$(cat "$W/result" 2>/dev/null)" != one ]; then
    fail "first run did not write its result from standard input"
    evidence "$D/first.err"
    finish
    return
  fi
  if [ "$(first_state "$D/first.err")" = other ]; then
    not_applicable "$CASE" "first run neither recorded nor refused: $(tail -n 1 "$D/first.err" | cut -c1-120)"
    return
  fi
  printf 'two\n' > "$W/config"
  run_stoop "$D/second.err" 120 'cat > result' < "$W/config"
  if [ "$(cat "$W/result" 2>/dev/null)" != two ]; then
    if has "$D/second.err" '^stoop: skip '; then
      fail "second run skipped after the file on standard input changed, so the result is stale"
    else
      fail "second run did not write the changed file's content"
    fi
    evidence "$D/second.err"
  fi
  finish
}

# A previously recorded proof without a checkout descriptor cannot be reused when
# a later invocation receives one, even when its other inputs still match.
inherited_stdin_reuse_boundary() {
  begin inherited-stdin-reuse-boundary
  printf 'from-file\n' > "$W/config"
  run_stoop "$D/first.err" 120 'cat > result' < /dev/null
  run_stoop "$D/control.err" 120 'cat > result' < /dev/null
  if ! has "$D/control.err" '^stoop: skip '; then
    fail "plain stdin control did not reuse its proof"
    evidence "$D/control.err"
  fi
  run_stoop "$D/file.err" 120 'cat > result' < "$W/config"
  if [ "$(cat "$W/result" 2>/dev/null)" != from-file ] ||
     ! has "$D/file.err" 'not traced \(descriptor 0 is a file inside the checkout'; then
    fail "a proof recorded without the inherited file was reused with it"
    evidence "$D/file.err"
  fi
  finish
}

inherited_fd63() {
  begin inherited-fd63-file
  printf 'from-fd63\n' > "$W/config"
  run_stoop "$D/run.err" 120 'cat /dev/fd/63 > result' 63< "$W/config"
  if [ "$(cat "$W/result" 2>/dev/null)" != from-fd63 ] ||
     ! has "$D/run.err" 'not traced \(descriptor 63 is a file inside the checkout'; then
    fail "descriptor 63 was not delivered through the untraced path"
    evidence "$D/run.err"
  fi
  finish
}

control_inherited_stdin() {
  begin control-inherited-stdin-unchanged-skips
  printf 'one\n' > "$W/config"
  run_stoop "$D/first.err" 120 'cat < config > result'
  run_stoop "$D/second.err" 120 'cat < config > result'
  if ! has "$D/second.err" '^stoop: skip '; then
    fail "an unchanged file opened inside the command was not reused"
    evidence "$D/second.err"
  fi
  printf 'two\n' > "$W/config"
  run_stoop "$D/changed.err" 120 'cat < config > result'
  if has "$D/changed.err" '^stoop: skip ' || [ "$(cat "$W/result")" != two ]; then
    fail "the changed file opened inside the command did not trigger a rerun"
    evidence "$D/changed.err"
  fi
  finish
}

inherited_stdout() {
  begin inherited-stdout-file-truncated
  run_stoop "$D/first.err" 120 'echo first' > "$W/out.txt"
  if [ "$(first_state "$D/first.err")" = other ]; then
    not_applicable "$CASE" "first run neither recorded nor refused: $(tail -n 1 "$D/first.err" | cut -c1-120)"
    return
  fi
  run_stoop "$D/second.err" 120 'echo first' > "$W/out.txt"
  if [ "$(cat "$W/out.txt" 2>/dev/null)" != first ]; then
    fail "second run left standard output empty, so a skip ignored the file it truncated"
    evidence "$D/second.err"
  fi
  finish
}

control_inherited_stdout() {
  begin control-inherited-stdout-devnull-skips
  run_stoop "$D/first.err" 120 'echo first' > /dev/null
  run_stoop "$D/second.err" 120 'echo first' > /dev/null
  if ! has "$D/second.err" '^stoop: skip '; then
    fail "an unchanged run with standard output on /dev/null was not reused"
    evidence "$D/second.err"
  fi
  finish
}

inherited_fd3() {
  begin inherited-fd3-config-change
  printf 'one\n' > "$W/config"
  run_stoop "$D/first.err" 120 'cat <&3 > result' 3< "$W/config"
  if [ "$(cat "$W/result" 2>/dev/null)" != one ]; then
    not_applicable "$CASE" "descriptor 3 did not reach the command on $TIER"
    return
  fi
  if [ "$(first_state "$D/first.err")" = other ]; then
    not_applicable "$CASE" "first run neither recorded nor refused: $(tail -n 1 "$D/first.err" | cut -c1-120)"
    return
  fi
  printf 'two\n' > "$W/config"
  run_stoop "$D/second.err" 120 'cat <&3 > result' 3< "$W/config"
  if [ "$(cat "$W/result" 2>/dev/null)" != two ]; then
    fail "result is stale after the file on descriptor 3 changed"
    evidence "$D/second.err"
  fi
  finish
}

control_inherited_fd3() {
  begin control-inherited-fd3-unchanged-skips
  printf 'one\n' > "$W/config"
  run_stoop "$D/first.err" 120 'exec 3< config; cat <&3 > result'
  run_stoop "$D/second.err" 120 'exec 3< config; cat <&3 > result'
  if ! has "$D/second.err" '^stoop: skip '; then
    fail "an unchanged file opened on descriptor 3 inside the command was not reused"
    evidence "$D/second.err"
  fi
  finish
}

# E8: a directory opened as standard input. Reads through /proc/self/fd/0 resolve
# in the backing directory, so the command never touches the mount.
inherited_directory_stdin() {
  begin inherited-directory-stdin
  if [ "$(uname -s)" != Linux ]; then
    not_applicable "$CASE" "reads through /proc/self/fd, so Linux only"
    return
  fi
  printf 'one\n' > "$W/config"
  run_stoop "$D/first.err" 120 'cat /proc/self/fd/0/config > result' < "$W"
  if [ "$(cat "$W/result" 2>/dev/null)" != one ]; then
    fail "first run did not read the file through the directory on standard input"
    evidence "$D/first.err"
    finish
    return
  fi
  if [ "$(first_state "$D/first.err")" = other ]; then
    not_applicable "$CASE" "first run neither recorded nor refused: $(tail -n 1 "$D/first.err" | cut -c1-120)"
    return
  fi
  printf 'two\n' > "$W/config"
  run_stoop "$D/second.err" 120 'cat /proc/self/fd/0/config > result' < "$W"
  if [ "$(cat "$W/result" 2>/dev/null)" != two ]; then
    fail "result is stale after the file behind a directory on standard input changed"
    evidence "$D/second.err"
  fi
  finish
}

control_stdin_devnull() {
  begin control-stdin-devnull-skips
  run_stoop "$D/first.err" 120 'echo first > result' < /dev/null
  run_stoop "$D/second.err" 120 'echo first > result' < /dev/null
  if ! has "$D/second.err" '^stoop: skip '; then
    fail "an unchanged run with standard input on /dev/null was not reused"
    evidence "$D/second.err"
  fi
  finish
}

long_tmpdir_records() {
  begin long-tmpdir-records
  if [ "$TIER" = macos ]; then
    not_applicable "$CASE" "Linux tiers only"
    return
  fi
  local padding tmpdir
  printf -v padding '%*s' 49 ''
  padding="${padding// /X}"
  tmpdir="$(mktemp -d "/tmp/stoop-$padding")" || {
    fail "could not create long TMPDIR"
    finish
    return
  }
  if [ "${#tmpdir}" -ne 60 ]; then
    fail "expected a 60-byte TMPDIR, got ${#tmpdir}"
  else
    local EXTRA="TMPDIR=$tmpdir"
    run_stoop "$D/run.err" 120 'echo RAN > ran'
    local rc=$?
    if [ "$rc" -ne 0 ] || [ "$(cat "$W/ran" 2>/dev/null)" != RAN ] ||
       ! has "$D/run.err" '^stoop: recorded '; then
      fail "tier $TIER did not record with a 60-byte TMPDIR (exit $rc)"
      evidence "$D/run.err"
    fi
  fi
  rmdir "$tmpdir" 2>/dev/null || fail "long TMPDIR was not empty after the run"
  finish
}

control_nfs_setup() {
  begin control-nfs-setup-records
  if [ "$TIER" != nfs-sudo ]; then
    not_applicable "$CASE" "nfs-sudo tier only"
    return
  fi
  run_stoop "$D/control.err" 120 'echo RAN > ran'
  local rc=$?
  if [ "$rc" -ne 0 ] || [ "$(cat "$W/ran" 2>/dev/null)" != RAN ] ||
     ! has "$D/control.err" 'frontend=nfs tier=nfs-sudo$' ||
     ! has "$D/control.err" '^stoop: recorded '; then
    fail "nfs-sudo did not record a healthy run (exit $rc)"
    evidence "$D/control.err"
  fi
  finish
}

nfs_setup_failure() {
  begin nfs-setup-failure-falls-through
  if [ "$TIER" != nfs-sudo ]; then
    not_applicable "$CASE" "nfs-sudo tier only"
    return
  fi
  local EXTRA="STOOP_TEST_NFS_SETUP_FAIL=1"
  run_stoop "$D/fault.err" 120 'echo RAN > ran; exit 7'
  local rc=$? ran
  ran="$(cat "$W/ran" 2>/dev/null || echo missing)"
  if [ "$rc" -ne 7 ] || [ "$ran" != RAN ] ||
     ! has "$D/fault.err" 'not traced \(overlay could not start: nfs-sudo:' ||
     ! has "$D/fault.err" 'injected NFS setup failure' ||
     ! has "$D/fault.err" 'running without a proof' ||
     has "$D/fault.err" '^stoop: recorded '; then
    fail "setup failure did not run without a proof (exit $rc, ran $ran)"
    evidence "$D/fault.err"
  fi
  finish
}

# Item 1: a FUSE mount that accepts INIT and then never answers must not hang the
# command. The fault is STOOP_TEST_FUSE_NO_REPLY, a fault-injection build switch.

control_no_reply_tier() {
  begin control-tier-records-without-fault
  if [ "$TIER" = macos ]; then
    not_applicable "$CASE" "Linux tiers only"
    return
  fi
  run_stoop "$D/control.err" 120 'echo answered > result'
  local rc=$?
  if [ "$rc" -ne 0 ] || [ "$(cat "$W/result" 2>/dev/null)" != answered ] ||
    ! has "$D/control.err" '^stoop: recorded '; then
    fail "tier $TIER did not record a healthy run (exit $rc)"
    evidence "$D/control.err"
  fi
  if has "$D/control.err" 'mount check answered in '; then
    grep 'mount check answered in ' "$D/control.err" | sed 's/^/INFO healthy /'
  fi
  finish
}

no_reply_mount() {
  begin no-reply-mount-does-not-hang
  if [ "$TIER" = macos ]; then
    not_applicable "$CASE" "Linux tiers only"
    return
  fi
  local EXTRA="STOOP_TEST_FUSE_NO_REPLY=1"
  run_stoop "$D/fault.err" 60 "echo \$\$ > '$D/command.pid'; echo answered > result"
  local rc=$?
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    fail "command did not finish within 60 s on tier $TIER: the mount accepted INIT and never answered (exit $rc)"
    evidence "$D/fault.err"
    finish
    return
  fi
  if [ "$(cat "$W/result" 2>/dev/null)" != answered ]; then
    fail "command did not write its result (exit $rc)"
    evidence "$D/fault.err"
  elif [ "$TIER" = nfs-sudo ]; then
    if ! has "$D/fault.err" '^stoop: recorded '; then
      fail "nfs-sudo did not record, although the fault only reaches FUSE"
      evidence "$D/fault.err"
    fi
  elif ! has "$D/fault.err" 'mount did not answer within'; then
    fail "tier $TIER ended without reporting the unanswered mount"
    evidence "$D/fault.err"
  elif ! has "$D/fault.err" "tier=$TIER unavailable: mount did not answer within"; then
    fail "the unavailable tier was not reported"
    evidence "$D/fault.err"
  elif ! has "$D/fault.err" 'running without a proof' ||
       has "$D/fault.err" '^stoop: recorded '; then
    fail "the single silent tier did not fall back without a proof"
    evidence "$D/fault.err"
  fi
  if [ "$TIER" != nfs-sudo ] && [ -s "$D/command.pid" ] &&
     kill -0 "$(cat "$D/command.pid")" 2>/dev/null; then
    fail "the fallback command remained alive after stoop returned"
  fi
  if [ -r /proc/self/mountinfo ] &&
     awk -v root="$W" '$5 == root { found=1 } END { exit !found }' /proc/self/mountinfo; then
    fail "a mount remained at the checkout after stoop returned"
  fi
  finish
}

control_fuse_first() {
  begin control-fuse-first-without-fault
  if [ "$TIER" != fuse-sudo ]; then
    not_applicable "$CASE" "runs with the fuse-sudo tier only"
    return
  fi
  local TIERS="fuse-sudo,nfs-sudo"
  run_stoop "$D/control.err" 120 'echo answered > result'
  if ! has "$D/control.err" 'frontend=fuse tier=fuse-sudo$' || ! has "$D/control.err" '^stoop: recorded '; then
    fail "without the fault, fuse-sudo was not the tier that recorded the run"
    evidence "$D/control.err"
  fi
  finish
}

no_reply_falls_through() {
  begin no-reply-falls-through-to-nfs
  case "$TIER" in
    fuse-userns | fuse-sudo | fuse-host) ;;
    *) not_applicable "$CASE" "FUSE tiers only"; return ;;
  esac
  local TIERS="$TIER,nfs-sudo"
  local EXTRA="STOOP_TEST_FUSE_NO_REPLY=1"
  run_stoop "$D/fault.err" 60 'echo answered > result'
  local rc=$?
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    fail "did not finish within 60 s: $TIER never reported the unanswered mount (exit $rc)"
    evidence "$D/fault.err"
  elif [ "$(cat "$W/result" 2>/dev/null)" != answered ]; then
    fail "command did not write its result (exit $rc)"
    evidence "$D/fault.err"
  elif ! has "$D/fault.err" 'frontend=nfs tier=nfs-sudo$'; then
    fail "nfs-sudo was not selected after $TIER failed to answer"
    evidence "$D/fault.err"
  elif ! has "$D/fault.err" '^stoop: recorded '; then
    fail "nfs-sudo ran but did not record"
    evidence "$D/fault.err"
  elif ! has "$D/fault.err" "tier=$TIER unavailable: mount did not answer within"; then
    fail "$TIER did not report the unanswered mount before nfs-sudo was tried"
    evidence "$D/fault.err"
  fi
  finish
}

# Item 1a: the helper's first process fails before it reports started. The tier must
# not hang the command. It falls through, and when no tier is left the command runs
# without a proof and exits with its own status. The fault is
# STOOP_TEST_INIT_FAIL_BEFORE_START, a fault-injection build switch that makes the
# first process fail at its proc mount, before the started line.
#
# The control records a healthy run through the same tier (control-tier-records-without-fault).

control_init_direct() {
  begin control-init-direct-argv-records
  if ! linux_helper_tier; then
    not_applicable "$CASE" "Linux helper tiers only (fuse-userns, fuse-sudo, nfs-sudo)"
    return
  fi
  run_argv "$D/control.err" 60 "$W" /bin/true
  local rc=$?
  if [ "$rc" -ne 0 ] || ! has "$D/control.err" '^stoop: recorded '; then
    fail "a valid program run directly was not recorded on tier $TIER (exit $rc)"
    evidence "$D/control.err"
  fi
  finish
}

first_process_fails_before_start() {
  begin first-process-fails-before-start
  if ! linux_helper_tier; then
    not_applicable "$CASE" "Linux helper tiers only (fuse-userns, fuse-sudo, nfs-sudo)"
    return
  fi
  local EXTRA="STOOP_TEST_INIT_FAIL_BEFORE_START=1"
  run_stoop "$D/fault.err" 60 'echo answered > result'
  local rc=$?
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    fail "the run did not finish within 60 s: the first process failed before it reported started, and the launcher waited on the helper (exit $rc)"
    evidence "$D/fault.err"
  elif [ "$(cat "$W/result" 2>/dev/null)" != answered ]; then
    fail "the command did not run without a proof (exit $rc)"
    evidence "$D/fault.err"
  elif [ "$rc" -ne 0 ]; then
    fail "the command's own status is 0, but stoop exited $rc"
    evidence "$D/fault.err"
  elif ! has "$D/fault.err" 'mount proc'; then
    fail "the tier's reason was not reported"
    evidence "$D/fault.err"
  elif ! has "$D/fault.err" 'running without a proof'; then
    fail "the run did not say that it ran without a proof"
    evidence "$D/fault.err"
  fi
  finish
}

# Item 1a neighbours. A program that does not exist, a file that is not executable and
# a working directory that cannot be entered each fail in the first process, after
# started. Each must return promptly, with the exit status and the reason that the
# same command gets without the overlay (plain_run, STOOP_OFF).

judge_refused() {  # <plain rc> <plain stderr> <overlay rc> <overlay stderr> <reason>
  local plain_rc="$1" plain_err="$2" rc="$3" err="$4" reason="$5"
  info "without overlay: exit $plain_rc: $(tail -n 1 "$plain_err" | cut -c1-140)"
  info "with overlay: exit $rc: $(tail -n 1 "$err" | cut -c1-140)"
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    fail "did not return within 45 s (exit $rc): the launcher and the helper waited on each other"
    evidence "$err"
  elif [ -n "$reason" ] && ! has "$plain_err" "$reason"; then
    fail "harness: the run without the overlay does not carry the reason '$reason'"
    evidence "$plain_err"
  elif [ "$rc" -ne "$plain_rc" ]; then
    fail "exit status $rc differs from $plain_rc without the overlay"
    evidence "$err"
  elif [ -n "$reason" ] && ! has "$err" "$reason"; then
    fail "the reason '$reason' is missing from the run with the overlay"
    evidence "$err"
  fi
}

init_missing_program() {
  begin init-missing-program
  if ! linux_helper_tier; then
    not_applicable "$CASE" "Linux helper tiers only (fuse-userns, fuse-sudo, nfs-sudo)"
    return
  fi
  plain_run "$D/plain.err" "$W" /nonexistent/stoop-review-missing
  local plain_rc=$?
  run_argv "$D/run.err" 45 "$W" /nonexistent/stoop-review-missing
  local rc=$?
  judge_refused "$plain_rc" "$D/plain.err" "$rc" "$D/run.err" 'No such file or directory'
  finish
}

init_not_executable() {
  begin init-not-executable
  if ! linux_helper_tier; then
    not_applicable "$CASE" "Linux helper tiers only (fuse-userns, fuse-sudo, nfs-sudo)"
    return
  fi
  printf '#!/bin/sh\necho ran > result\n' > "$W/tool"
  chmod 0644 "$W/tool"
  plain_run "$D/plain.err" "$W" "$W/tool"
  local plain_rc=$?
  run_argv "$D/run.err" 45 "$W" "$W/tool"
  local rc=$?
  if [ -e "$W/result" ]; then
    fail "the command ran although the file is not executable"
  fi
  judge_refused "$plain_rc" "$D/plain.err" "$rc" "$D/run.err" 'Permission denied'
  finish
}

init_cwd_locked() {
  begin init-cwd-not-enterable
  if ! linux_helper_tier; then
    not_applicable "$CASE" "Linux helper tiers only (fuse-userns, fuse-sudo, nfs-sudo)"
    return
  fi
  mkdir "$W/locked"
  # The shell enters the directory while it is searchable, then removes the search
  # permission, so stoop starts inside it and the command cannot enter it.
  (cd "$W/locked" && chmod 000 "$W/locked" &&
    "$TIMEOUT" -k 5 45 env -u STOOP_OVERLAY_TIERS -u STOOP_FULL STOOP_OFF=1 STOOP_DEBUG=1 \
      "$BIN" run --root "$W" --store "$S" --key review -- /bin/true) 2>"$D/plain.err"
  local plain_rc=$?
  chmod 0755 "$W/locked"
  (cd "$W/locked" && chmod 000 "$W/locked" &&
    "$TIMEOUT" -k 5 45 env -u STOOP_OFF -u STOOP_FULL STOOP_DEBUG=1 \
      STOOP_OVERLAY_TIERS="$TIERS" "$BIN" run --root "$W" --store "$S" --observer overlay --key review -- /bin/true) 2>"$D/run.err"
  local rc=$?
  chmod 0755 "$W/locked"
  judge_refused "$plain_rc" "$D/plain.err" "$rc" "$D/run.err" ''
  finish
}

# Item 3 (F16): on the host-wide tier the command must not outlive its guard.
# The heartbeat is written outside the checkout, so a live command is visible
# without touching the mount.

guard_death() {
  begin guard-death-stops-command
  if [ "$TIER" != fuse-host ]; then
    not_applicable "$CASE" "only the host-wide tier runs a guard process"
    return
  fi
  local heartbeat="$D/heartbeat" pidfile="$D/command.pid" script
  script="echo \$\$ > '$pidfile'; i=0; while [ \$i -lt 300 ]; do i=\$((i + 1)); echo \$i > '$heartbeat'; sleep 0.2; done"
  run_stoop "$D/run.err" 90 "$script" &
  local runner=$! waited=0
  while [ ! -s "$heartbeat" ] && [ "$waited" -lt 150 ]; do
    sleep 0.2
    waited=$((waited + 1))
  done
  local guard h1 h2 h3 h4
  guard="$(pgrep -n -f '__fuse_guard' || true)"
  h1="$(cat "$heartbeat" 2>/dev/null)"
  sleep 1
  h2="$(cat "$heartbeat" 2>/dev/null)"
  if [ -z "$guard" ] || [ -z "$h1" ] || [ "$h1" = "$h2" ]; then
    fail "control: no guard process, or no progress before the guard was killed (guard=${guard:-none}, heartbeat $h1 then $h2)"
    evidence "$D/run.err"
  else
    kill -KILL "$guard" 2>/dev/null || true
    sleep 3
    h3="$(cat "$heartbeat" 2>/dev/null)"
    sleep 2
    h4="$(cat "$heartbeat" 2>/dev/null)"
    if [ -z "$h3" ] || [ -z "$h4" ]; then
      fail "harness: the heartbeat could not be read after the guard was killed"
    elif [ "$h3" != "$h4" ]; then
      fail "the command kept writing after its guard was killed (heartbeat $h3 then $h4)"
    fi
  fi
  kill -KILL "$(cat "$pidfile" 2>/dev/null)" 2>/dev/null || true
  wait "$runner" 2>/dev/null || true
  # The dead guard cannot unmount its mounts, so unmount them now.
  settle 5
  finish
}

control_fuse_host() {
  begin control-fuse-host-records
  if [ "$TIER" != fuse-host ]; then
    not_applicable "$CASE" "runs with the fuse-host tier only"
    return
  fi
  run_stoop "$D/run.err" 120 'echo ok > result'
  local rc=$?
  if [ "$rc" -ne 0 ] || [ "$(cat "$W/result" 2>/dev/null)" != ok ] ||
    ! has "$D/run.err" '^stoop: recorded '; then
    fail "fuse-host did not record a healthy run (exit $rc)"
    evidence "$D/run.err"
  fi
  finish
}

# Item 4 (E10): a process the command started must not keep working in the backing
# tree after the proof is saved. Linux runs the command in a private PID namespace,
# so the late write is expected to be absent there. macOS has no such namespace.

descendant_outlives_linux() {
  begin descendant-outliving-command-ended
  if [ "$TIER" = macos ]; then
    not_applicable "$CASE" "the macOS case below covers macOS"
    return
  fi
  local script="(sleep 2; echo late > '$W/late.txt') & echo first > result"
  run_stoop "$D/run.err" 120 "$script"
  local rc=$?
  sleep 5
  if [ "$rc" -ne 0 ] || [ "$(cat "$W/result" 2>/dev/null)" != first ]; then
    fail "command did not complete (exit $rc)"
    evidence "$D/run.err"
  fi
  if [ -e "$W/late.txt" ]; then
    fail "a process started by the command wrote into the checkout after it returned"
  fi
  finish
}

descendant_outlives_macos() {
  begin descendant-outliving-command-refused
  if [ "$TIER" != macos ]; then
    not_applicable "$CASE" "macOS only: the guard waits for the command and no descendant"
    return
  fi
  local script="(cd / && sleep 3 && echo late >> '$W/late.txt') & echo first > result"
  run_stoop "$D/first.err" 120 "$script"
  if ! has "$D/first.err" '^stoop: not recorded: the checkout is still in use after the command ended' ||
     ! has "$D/first.err" '^stoop: held open by: .+ \(pid [0-9]+\)'; then
    fail "a live command-group descendant did not produce its refusal"
    evidence "$D/first.err"
  fi
  run_stoop "$D/second.err" 120 "$script"
  if has "$D/second.err" '^stoop: skip '; then
    fail "the second run reused a proof while a process started by the first run was still running"
    evidence "$D/first.err"
  fi
  finish
}

# A detached process leaves the command's group but still holds an overlay file.
# The kernel's ordinary unmount must report it busy before forced teardown.
detached_open_file_macos() {
  local NO_DEBUG="${1:-0}"
  if [ "$NO_DEBUG" = 1 ]; then
    begin detached-open-file-refused-without-debug
  else
    begin detached-open-file-refused
  fi
  if [ "$TIER" != macos ]; then
    not_applicable "$CASE" "macOS only"
    return
  fi
  printf 'input\n' > "$W/config"
  cat > "$D/hold.pl" <<'PERL'
use strict;
use warnings;
use POSIX qw(setsid);
setsid() >= 0 or die "setsid: $!";
open(my $held, '<', $ARGV[0]) or die "open: $!";
chdir('/') or die "chdir: $!";
open(my $ready, '>', $ARGV[1]) or die "ready: $!";
print $ready "$$\n";
close($ready);
sleep 30;
PERL
  local script="perl '$D/hold.pl' '$W/config' '$D/ready' & i=0; while [ ! -s '$D/ready' ] && [ \$i -lt 100 ]; do sleep .1; i=\$((i + 1)); done; test -s '$D/ready' && echo first > result"
  run_stoop "$D/run.err" 45 "$script"
  local rc=$?
  grep '^stoop: busy holder:' "$D/run.err" | sed 's/^/INFO detached /' || true
  if [ -s "$D/ready" ]; then kill "$(cat "$D/ready")" 2>/dev/null || true; fi
  if [ "$rc" -ne 0 ] || [ "$(cat "$W/result" 2>/dev/null)" != first ] ||
     ! has "$D/run.err" '^stoop: not recorded: the checkout is still in use after the command ended'; then
    fail "a detached process holding an overlay file did not refuse the proof (exit $rc)"
    evidence "$D/run.err"
  fi
  if [ "$NO_DEBUG" = 1 ]; then
    if ! awk '/^stoop: not recorded: the checkout is still in use after the command ended$/ { getline; if ($0 ~ /^stoop: held open by: /) found=1 } END { exit !found }' "$D/run.err"; then
      fail "the holder description was missing or not on the next line"
      evidence "$D/run.err"
    fi
  elif has "$D/run.err" '^stoop: set STOOP_DEBUG=1 to list the processes holding it$'; then
    fail "the no-debug hint was printed with STOOP_DEBUG set"
  fi
  finish
}

control_descendant_free() {
  begin control-descendant-free-run-skips
  run_stoop "$D/first.err" 120 'echo first > result'
  run_stoop "$D/second.err" 120 'echo first > result'
  if ! has "$D/second.err" '^stoop: skip '; then
    fail "an unchanged run without descendants was not reused"
    evidence "$D/second.err"
  fi
  finish
}

no_reply_automatic_order() {
  begin no-reply-automatic-order
  if [ "$TIER" != fuse-userns ]; then
    not_applicable "$CASE" "exercised once per architecture in the userns job"
    return
  fi
  local TIERS="fuse-userns,fuse-sudo,nfs-sudo,fuse-host"
  local EXTRA="STOOP_TEST_FUSE_NO_REPLY=1"
  run_stoop "$D/fault.err" 60 'echo answered > result'
  local rc=$?
  if [ "$rc" -ne 0 ] || [ "$(cat "$W/result" 2>/dev/null)" != answered ] ||
     ! has "$D/fault.err" 'tier=fuse-userns unavailable: mount did not answer within' ||
     ! has "$D/fault.err" 'tier=fuse-sudo unavailable: mount did not answer within' ||
     ! has "$D/fault.err" 'frontend=nfs tier=nfs-sudo$' ||
     ! has "$D/fault.err" '^stoop: recorded '; then
    fail "automatic order did not skip both silent FUSE tiers and record with NFS (exit $rc)"
    evidence "$D/fault.err"
  fi
  finish
}

# Detect a duplicate when the supervising helper dies after the command starts.
# The command writes outside the checkout, so another launch cannot hide the write.
helper_death_after_spawn() {
  begin helper-death-after-spawn
  if [ "$TIER" = macos ]; then
    not_applicable "$CASE" "Linux helper and host guard only"
    return
  fi
  local target="$D/executions" EXTRA="STOOP_TEST_KILL_HELPER_AFTER_SPAWN=$D/executions"
  run_stoop "$D/fault.err" 45 "echo execution >> '$target'; sleep 1"
  local rc=$? lines
  sleep 2
  lines="$(wc -l < "$target" 2>/dev/null || echo 0)"
  if [ "$lines" -ne 1 ]; then
    fail "expected exactly one command execution after helper death, got $lines"
    evidence "$D/fault.err"
  elif [ "$rc" -eq 0 ] || [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    fail "helper death must be reported without another command run (exit $rc)"
    evidence "$D/fault.err"
  elif ! has "$D/fault.err" 'stoop: test fault (exiting namespace init|terminating guard) after spawn'; then
    fail "helper-death fault was not reached"
    evidence "$D/fault.err"
  elif has "$D/fault.err" '^stoop: recorded '; then
    fail "a proof was recorded after the helper died"
  fi
  finish
}

# The owner may die while its command is running. No command or late write may survive it.
owner_sigkill_stops_command() {
  begin owner-sigkill-stops-command
  if [ "$TIER" = macos ]; then
    not_applicable "$CASE" "covered by overlay-macos-proof.sh"
    return
  fi
  printf 'input\n' > "$W/input"
  local token="$D/owner-death-command" script owner shell_pid="" sleep_pid="" pid comm state
  local waited=0
  # The command shell expands its positional arguments, not the proof harness.
  # shellcheck disable=SC2016
  script='printf ready > "$1"; sleep 4; printf finished > "$2"; printf late > late.txt'
  (cd "$W" && exec env -u STOOP_OFF -u STOOP_FULL -u STOOP_NO_RECORD \
    STOOP_DEBUG=1 STOOP_OVERLAY_TIERS="$TIERS" "$BIN" run --root "$W" --store "$S" \
    --observer overlay --key owner-death -- /bin/sh -c "$script" sh "$D/started" "$D/finished" "$token") \
    >"$D/owner.out" 2>"$D/owner.err" &
  owner=$!
  while [ ! -e "$D/started" ] && kill -0 "$owner" 2>/dev/null && [ "$waited" -lt 300 ]; do
    sleep 0.1
    waited=$((waited + 1))
  done
  if [ ! -e "$D/started" ]; then
    fail "the command did not start before owner death"
    kill -KILL "$owner" 2>/dev/null || true
    wait "$owner" 2>/dev/null || true
    evidence "$D/owner.err"
    finish
    return
  fi
  if [ "$TIER" = nfs-sudo ]; then
    has "$D/owner.err" '^stoop: mounted NFS with ' || fail "the NFS mount was not observed"
  else
    has "$D/owner.err" "^stoop: overlay frontend=fuse tier=$TIER$" || fail "the requested FUSE tier was not observed"
  fi
  for pid in $(pgrep -f -- "$token" 2>/dev/null || true); do
    comm="$(ps -o comm= -p "$pid" 2>/dev/null | tr -d '[:space:]')"
    [ "$comm" = sh ] && shell_pid="$pid"
  done
  waited=0
  while [ -n "$shell_pid" ] && [ -z "$sleep_pid" ] && [ "$waited" -lt 20 ]; do
    sleep_pid="$(pgrep -P "$shell_pid" -x sleep 2>/dev/null || true)"
    [ -n "$sleep_pid" ] || sleep 0.1
    waited=$((waited + 1))
  done
  if [ -z "$shell_pid" ] || [ -z "$sleep_pid" ]; then
    fail "the running shell and its sleep process were not observed"
  fi
  if ! kill -KILL "$owner" 2>/dev/null; then
    fail "stoop exited before it could be killed"
  fi
  wait "$owner" 2>/dev/null || true
  sleep 5
  for pid in $shell_pid $sleep_pid; do
    state="$(ps -o stat= -p "$pid" 2>/dev/null | tr -d '[:space:]')"
    if [ -n "$state" ] && [[ "$state" != Z* ]]; then
      fail "command process $pid survived owner SIGKILL (state $state)"
      kill -KILL "$pid" 2>/dev/null || true
    fi
  done
  [ ! -e "$D/finished" ] || fail "the command reached its final marker after owner SIGKILL"
  if ! "$TIMEOUT" -k 1 5 ls "$W" >"$D/ls.out" 2>"$D/ls.err"; then
    fail "the checkout did not list after owner SIGKILL"
    evidence "$D/ls.err"
  elif [ -e "$W/late.txt" ]; then
    fail "the command wrote into the checkout after owner SIGKILL"
  fi
  run_argv "$D/recovery.err" 45 "$W" /bin/cat input >"$D/recovery.out"
  local rc=$?
  if [ "$rc" -ne 0 ] || ! has "$D/recovery.err" '^stoop: recorded '; then
    fail "the next ordinary run did not record (exit $rc)"
    evidence "$D/recovery.err"
  fi
  finish
}

control_helper_alive() {
  begin control-helper-alive
  local target="$D/executions"
  run_stoop "$D/control.err" 45 "echo execution >> '$target'"
  local rc=$? lines
  lines="$(wc -l < "$target" 2>/dev/null || echo 0)"
  if [ "$rc" -ne 0 ] || [ "$lines" -ne 1 ] || ! has "$D/control.err" '^stoop: recorded '; then
    fail "healthy helper did not record exactly one command (exit $rc, lines $lines)"
    evidence "$D/control.err"
  fi
  finish
}

# Run the same command at base and head to compare the proof's input count.
mount_check_input_count() {
  begin mount-check-input-count
  printf 'input\n' > "$W/input"
  run_stoop "$D/first.err" 120 'cat input > result'
  run_stoop "$D/second.err" 120 'cat input > result'
  local count
  grep '^stoop: recorded [0-9][0-9]* inputs' "$D/first.err" | sed 's/^/INFO original /' || true
  count="$(sed -nE 's/^stoop: skip review: ([0-9]+) inputs unchanged.*/\1/p' "$D/second.err")"
  if [ -z "$count" ]; then
    fail "unchanged command did not skip, so its input count cannot be compared"
    evidence "$D/second.err"
  else
    info "recorded-input-count=$count"
  fi
  finish
}

default_store_mount_check() {
  begin default-store-mount-check
  printf 'input\n' > "$W/input"
  (cd "$D" && "$TIMEOUT" -k 5 60 env -u STOOP_OFF -u STOOP_FULL -u STOOP_STORE \
    STOOP_DEBUG=1 STOOP_OVERLAY_TIERS="$TIER" \
    /bin/sh -c 'cd "$1" && shift && exec "$@"' sh "$W" \
    "$BIN" run --root "$W" --observer overlay --key review -- /bin/sh -c 'cat input > result') \
    > "$D/run.out" 2>&1
  local rc=$?
  sed 's/^/INFO default-store /' "$D/run.out"
  if [ "$rc" -ne 0 ] || [ "$(cat "$W/result" 2>/dev/null)" != input ] ||
     [ ! -d "$W/.stoop" ] || ! has "$D/run.out" '^stoop: recorded [0-9]+ inputs' ||
     ! has "$D/run.out" 'mount check answered in '; then
    fail "default-store mount check did not run and record (exit $rc)"
  fi
  finish
}

# A pipe is neither a file input nor a directory, so this isolates fd inheritance.
inherited_pipe_fd3() {
  begin inherited-pipe-fd3
  plain_run "$D/plain.err" "$W" /bin/sh -c 'cat <&3' >"$D/plain.out" 3< <(printf 'payload\n')
  local plain_rc=$?
  run_stoop "$D/overlay.err" 120 'cat <&3' >"$D/overlay.out" 3< <(printf 'payload\n')
  local rc=$?
  info "plain exit=$plain_rc output=$(cat "$D/plain.out"); tier=$TIER exit=$rc output=$(cat "$D/overlay.out")"
  if [ "$plain_rc" -ne 0 ] || [ "$(cat "$D/plain.out")" != payload ]; then
    fail "plain-run pipe control did not reach descriptor 3"
    evidence "$D/plain.err"
  elif [ "$rc" -ne "$plain_rc" ] || [ "$(cat "$D/overlay.out")" != payload ]; then
    fail "descriptor 3 pipe was not passed through tier $TIER"
    evidence "$D/overlay.err"
  elif { [ "$TIER" = fuse-sudo ] || [ "$TIER" = nfs-sudo ]; } &&
       ! has "$D/overlay.err" '^stoop: recorded '; then
    fail "the sudo tier delivered descriptor 3 but did not record"
    evidence "$D/overlay.err"
  fi
  finish
}

# Compare the same pipe and append-file descriptors with an untraced run.
forwarded_pipe_and_append() {
  begin forwarded-pipe-and-append
  local fdroot=/proc/self/fd
  [ "$TIER" = macos ] && fdroot=/dev/fd
  local common="test -e '$fdroot/7' && test -e '$fdroot/9' && printf pipe >&7 && printf append >&9"
  local flags="python3 -c 'import fcntl; print(fcntl.fcntl(7, fcntl.F_GETFL)); print(fcntl.fcntl(9, fcntl.F_GETFL))'"
  plain_run "$D/plain.err" "$W" /bin/sh -c "$common && $flags > '$D/plain.flags'" \
    7> >(cat > "$D/plain.pipe") 9>> "$D/plain.append"
  local plain_rc=$?
  run_stoop "$D/overlay.err" 120 "$common && $flags > '$D/overlay.flags'" \
    7> >(cat > "$D/overlay.pipe") 9>> "$D/overlay.append"
  local rc=$? waited=0
  while { [ ! -s "$D/plain.pipe" ] || [ ! -s "$D/overlay.pipe" ]; } && [ "$waited" -lt 50 ]; do
    sleep .1
    waited=$((waited + 1))
  done
  info "plain exit=$plain_rc pipe=$(cat "$D/plain.pipe" 2>/dev/null) append=$(cat "$D/plain.append" 2>/dev/null) flags=$(tr '\n' ',' < "$D/plain.flags" 2>/dev/null)"
  info "overlay exit=$rc pipe=$(cat "$D/overlay.pipe" 2>/dev/null) append=$(cat "$D/overlay.append" 2>/dev/null) flags=$(tr '\n' ',' < "$D/overlay.flags" 2>/dev/null)"
  if [ "$plain_rc" -ne 0 ] || [ "$(cat "$D/plain.pipe" 2>/dev/null)" != pipe ] ||
     [ "$(cat "$D/plain.append" 2>/dev/null)" != append ]; then
    fail "plain-run pipe or append control failed (exit $plain_rc)"
    evidence "$D/plain.err"
  elif [ "$rc" -ne 0 ] || [ "$(cat "$D/overlay.pipe" 2>/dev/null)" != pipe ] ||
       [ "$(cat "$D/overlay.append" 2>/dev/null)" != append ] ||
       ! cmp -s "$D/plain.flags" "$D/overlay.flags" ||
       ! has "$D/overlay.err" '^stoop: recorded '; then
    fail "descriptor numbers, bytes, flags, or recorded proof differed from plain (exit $rc)"
    evidence "$D/overlay.err"
  fi
  finish
}

cloexec_descriptor_absent() {
  begin cloexec-descriptor-absent
  local fdroot=/proc/self/fd
  [ "$TIER" = macos ] && fdroot=/dev/fd
  (cd "$D" && "$TIMEOUT" -k 5 120 env -u STOOP_OFF -u STOOP_FULL \
    STOOP_DEBUG=1 STOOP_OVERLAY_TIERS="$TIER" \
    python3 -c 'import os,sys; f=os.open(sys.argv[1],os.O_WRONLY|os.O_CREAT,0o600); os.dup2(f,8,inheritable=False); os.chdir(sys.argv[2]); os.execv(sys.argv[3],sys.argv[3:])' \
    "$D/cloexec" "$W" "$BIN" run --root "$W" --store "$S" --observer overlay --key review -- \
    /bin/sh -c "test ! -e '$fdroot/8' && echo absent > result") 2>"$D/run.err"
  local rc=$?
  if [ "$rc" -ne 0 ] || [ "$(cat "$W/result" 2>/dev/null)" != absent ] ||
     ! has "$D/run.err" '^stoop: recorded '; then
    fail "a close-on-exec descriptor reached the command or the run was not recorded (exit $rc)"
    evidence "$D/run.err"
  fi
  finish
}

receive_failure_runs_once() {
  begin receive-failure-runs-once
  case "$TIER" in
    fuse-sudo | nfs-sudo) ;;
    *) not_applicable "$CASE" "sudo helper tiers only"; return ;;
  esac
  local EXTRA="STOOP_TEST_FD_RECEIVE_FAIL=1"
  run_stoop "$D/run.err" 120 "echo execution >> '$D/executions'; printf pipe >&7" \
    7> >(cat > "$D/pipe")
  local rc=$? waited=0
  while [ ! -s "$D/pipe" ] && [ "$waited" -lt 50 ]; do
    sleep .1
    waited=$((waited + 1))
  done
  local lines
  lines="$(wc -l < "$D/executions" 2>/dev/null || echo 0)"
  if [ "$rc" -ne 0 ] || [ "$lines" -ne 1 ] || [ "$(cat "$D/pipe" 2>/dev/null)" != pipe ] ||
     ! has "$D/run.err" 'test fault injected inherited descriptor receive failure' ||
     ! has "$D/run.err" 'running without a proof' || has "$D/run.err" '^stoop: recorded '; then
    fail "receive failure did not fall through exactly once without a proof (exit $rc, lines $lines)"
    evidence "$D/run.err"
  fi
  finish
}

guard_alive_ten_seconds() {
  begin guard-alive-ten-seconds
  if [ "$TIER" != fuse-host ]; then
    not_applicable "$CASE" "fuse-host only"
    return
  fi
  run_stoop "$D/run.err" 45 'sleep 10; echo alive > result'
  local rc=$?
  if [ "$rc" -ne 0 ] || [ "$(cat "$W/result" 2>/dev/null)" != alive ] ||
     ! has "$D/run.err" '^stoop: recorded '; then
    fail "the command did not finish and record while its guard stayed alive (exit $rc)"
    evidence "$D/run.err"
  fi
  finish
}

macos_clean_unmount_samples() {
  begin macos-clean-unmount-samples
  if [ "$TIER" != macos ]; then
    not_applicable "$CASE" "macOS only"
    return
  fi
  local W S i recorded=0 skipped=0 refused=0 other=0
  for i in $(seq 1 20); do
    W="$D/work-$i"
    S="$D/store-$i"
    mkdir -p "$W" "$S"
    local script='printf one > one; printf two > two; printf three > three'
    run_stoop "$D/first-$i.err" 120 "$script"
    if has "$D/first-$i.err" '^stoop: recorded '; then
      recorded=$((recorded + 1))
      info "sample=$i state=recorded"
      run_stoop "$D/second-$i.err" 120 "$script"
      if has "$D/second-$i.err" '^stoop: skip '; then skipped=$((skipped + 1)); fi
    elif has "$D/first-$i.err" '^stoop: not recorded: '; then
      refused=$((refused + 1))
      info "sample=$i state=refused"
      grep '^stoop: busy holder:' "$D/first-$i.err" | sed "s/^/INFO sample=$i /" || true
      evidence "$D/first-$i.err"
    else
      other=$((other + 1))
      info "sample=$i state=other"
      evidence "$D/first-$i.err"
    fi
  done
  info "recorded=$recorded skipped=$skipped refused=$refused other=$other samples=20"
  if [ "$recorded" -ne 20 ] || [ "$skipped" -ne 20 ]; then
    fail "clean runs did not all record and skip"
  fi
  finish
}

macos_long_unmount_samples() {
  begin macos-long-unmount-samples
  if [ "$TIER" != macos ]; then
    not_applicable "$CASE" "macOS only"
    return
  fi
  local W S i recorded=0 skipped=0 refused=0 other=0
  local script='i=0; while [ $i -lt 200 ]; do printf x > f$i; i=$((i+1)); done; sleep 15; printf done > result'
  for i in $(seq 1 8); do
    W="$D/work-$i"
    S="$D/store-$i"
    mkdir -p "$W" "$S"
    run_stoop "$D/first-$i.err" 120 "$script"
    if has "$D/first-$i.err" '^stoop: recorded '; then
      recorded=$((recorded + 1))
      info "sample=$i state=recorded"
      run_stoop "$D/second-$i.err" 120 "$script"
      if has "$D/second-$i.err" '^stoop: skip '; then skipped=$((skipped + 1)); fi
    elif has "$D/first-$i.err" '^stoop: not recorded: '; then
      refused=$((refused + 1))
      info "sample=$i state=refused"
      grep '^stoop: busy holder:' "$D/first-$i.err" | sed "s/^/INFO long-sample=$i /" || true
      evidence "$D/first-$i.err"
    else
      other=$((other + 1))
      info "sample=$i state=other"
      evidence "$D/first-$i.err"
    fi
  done
  info "recorded=$recorded skipped=$skipped refused=$refused other=$other samples=8"
  if [ "$recorded" -ne 8 ] || [ "$skipped" -ne 8 ]; then
    fail "long clean runs did not all record and skip"
  fi
  finish
}

macos_relative_root_store() {
  begin macos-relative-root-store
  if [ "$TIER" != macos ]; then
    not_applicable "$CASE" "macOS only"
    return
  fi
  printf 'input\n' > "$W/input"
  local n rc
  for n in first second; do
    (cd "$D" && "$TIMEOUT" -k 5 120 env -u STOOP_OFF -u STOOP_FULL \
      STOOP_DEBUG=1 TMPDIR=../../../../../../../../tmp /bin/sh -c 'cd "$1" && shift && exec "$@"' sh "$W" \
      "$BIN" run --root . --store .proof-store --observer overlay --key review -- \
      /bin/sh -c 'cat input > result') 2>"$D/$n.err"
    rc=$?
    if [ "$rc" -ne 0 ]; then
      fail "relative root and store run failed (exit $rc)"
      evidence "$D/$n.err"
    fi
  done
  if ! has "$D/first.err" '^stoop: recorded ' || ! has "$D/second.err" '^stoop: skip '; then
    fail "relative root and store did not record then skip"
    evidence "$D/first.err"
    evidence "$D/second.err"
  fi
  finish
}

macos_subfolder_root() {
  begin macos-subfolder-root
  if [ "$TIER" != macos ]; then
    not_applicable "$CASE" "macOS only"
    return
  fi
  mkdir "$W/sub"
  printf 'input\n' > "$W/sub/input"
  local n rc
  for n in first second; do
    (cd "$D" && "$TIMEOUT" -k 5 120 env -u STOOP_OFF -u STOOP_FULL \
      STOOP_DEBUG=1 /bin/sh -c 'cd "$1" && shift && exec "$@"' sh "$W/sub" \
      "$BIN" run --root .. --store ../.proof-store --observer overlay --key review -- \
      /bin/sh -c 'cat input > result') 2>"$D/$n.err"
    rc=$?
    if [ "$rc" -ne 0 ]; then
      fail "subfolder run failed (exit $rc)"
      evidence "$D/$n.err"
    fi
  done
  if ! has "$D/first.err" '^stoop: recorded ' || ! has "$D/second.err" '^stoop: skip '; then
    fail "subfolder run did not record then skip"
    evidence "$D/first.err"
    evidence "$D/second.err"
  fi
  finish
}

echo "probe: $("$BIN" --version 2>/dev/null | head -n 1) rev=$(git rev-parse --short HEAD 2>/dev/null || echo unknown) tier=$TIER host=$(uname -sm)"
if [ "${STOOP_REVIEW_INPUT_ONLY:-0}" = 1 ]; then
  mount_check_input_count
  exit "$failed"
fi

macos_clean_unmount_samples
macos_long_unmount_samples
macos_relative_root_store
macos_subfolder_root
inherited_stdin
inherited_stdin_reuse_boundary
control_inherited_stdin
inherited_stdout
control_inherited_stdout
inherited_fd3
control_inherited_fd3
inherited_fd63
inherited_pipe_fd3
forwarded_pipe_and_append
cloexec_descriptor_absent
receive_failure_runs_once
inherited_directory_stdin
control_stdin_devnull
long_tmpdir_records
control_nfs_setup
nfs_setup_failure
control_no_reply_tier
no_reply_mount
control_fuse_first
no_reply_falls_through
no_reply_automatic_order
control_init_direct
first_process_fails_before_start
init_missing_program
init_not_executable
helper_death_after_spawn
owner_sigkill_stops_command
control_helper_alive
mount_check_input_count
default_store_mount_check
init_cwd_locked
guard_death
guard_alive_ten_seconds
control_fuse_host
descendant_outlives_linux
descendant_outlives_macos
detached_open_file_macos
detached_open_file_macos 1
control_descendant_free

echo "overall: $([ "$failed" -eq 0 ] && echo PASS || echo FAIL) tier=$TIER"
exit "$failed"

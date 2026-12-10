#!/usr/bin/env bash
# Review probe for the overlay launcher (S3 review items 1 to 4).
#
# Usage: overlay-review-launch.sh <stoop-binary> <tier>
#   tier: fuse-userns, fuse-sudo, nfs-sudo or fuse-host on Linux; container on a
#   Linux runner with Docker; macos on macOS.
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
  fuse-userns | fuse-sudo | nfs-sudo | fuse-host | container | macos) ;;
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
  elif has "$1" '^stoop: not recorded: '; then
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
  # shellcheck disable=SC2086
  (cd "$D" && "$TIMEOUT" -k 5 "$limit" env -u STOOP_OFF -u STOOP_FULL STOOP_DEBUG=1 \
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

# Run a shell script from the case directory inside the container. The case directory
# is mounted at /d, the checkout at /w and the proof store is /d/store.
docker_sh() {
  docker run --rm --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
    --device /dev/fuse -u "$(id -u):$(id -g)" -v "$BIN:/usr/local/bin/stoop:ro" \
    -v "$D:/d" -v "$W:/w" -w /w ubuntu:24.04 sh "/d/$1"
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

control_inherited_stdin() {
  begin control-inherited-stdin-unchanged-skips
  printf 'one\n' > "$W/config"
  run_stoop "$D/first.err" 120 'cat > result' < "$W/config"
  run_stoop "$D/second.err" 120 'cat > result' < "$W/config"
  if ! has "$D/second.err" '^stoop: skip '; then
    fail "an unchanged run with a file on standard input was not reused"
    evidence "$D/second.err"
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
  run_stoop "$D/first.err" 120 'cat <&3 > result' 3< "$W/config"
  if [ "$(cat "$W/result" 2>/dev/null)" != one ]; then
    not_applicable "$CASE" "descriptor 3 did not reach the command on $TIER"
    return
  fi
  run_stoop "$D/second.err" 120 'cat <&3 > result' 3< "$W/config"
  if ! has "$D/second.err" '^stoop: skip '; then
    fail "an unchanged run with a file on descriptor 3 was not reused"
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

# Item 1: a FUSE mount that accepts INIT and then never answers must not hang the
# command. The fault is STOOP_TEST_FUSE_NO_REPLY, a fault-injection build switch.

control_no_reply_tier() {
  begin control-tier-records-without-fault
  if [ "$TIER" = macos ] || [ "$TIER" = container ]; then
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
  finish
}

no_reply_mount() {
  begin no-reply-mount-does-not-hang
  if [ "$TIER" = macos ] || [ "$TIER" = container ]; then
    not_applicable "$CASE" "Linux tiers only"
    return
  fi
  local EXTRA="STOOP_TEST_FUSE_NO_REPLY=1"
  run_stoop "$D/fault.err" 60 'echo answered > result'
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
  if [ "$TIER" != fuse-sudo ]; then
    not_applicable "$CASE" "runs with the fuse-sudo tier only"
    return
  fi
  local TIERS="fuse-sudo,nfs-sudo"
  local EXTRA="STOOP_TEST_FUSE_NO_REPLY=1"
  run_stoop "$D/fault.err" 60 'echo answered > result'
  local rc=$?
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    fail "did not finish within 60 s: fuse-sudo never reported the unanswered mount, so nfs-sudo was not tried (exit $rc)"
    evidence "$D/fault.err"
  elif [ "$(cat "$W/result" 2>/dev/null)" != answered ]; then
    fail "command did not write its result (exit $rc)"
    evidence "$D/fault.err"
  elif ! has "$D/fault.err" 'frontend=nfs tier=nfs-sudo$'; then
    fail "nfs-sudo was not selected after fuse-sudo failed to answer"
    evidence "$D/fault.err"
  elif ! has "$D/fault.err" '^stoop: recorded '; then
    fail "nfs-sudo ran but did not record"
    evidence "$D/fault.err"
  elif ! has "$D/fault.err" 'mount did not answer within'; then
    fail "fuse-sudo did not report the unanswered mount before nfs-sudo was tried"
    evidence "$D/fault.err"
  fi
  finish
}

# Item 1a: a failure in the first process of the helper's PID namespace, after the
# parent has sent R, must come back to the user with its reason. A program that does
# not exist, a file that is not executable and a working directory that cannot be
# entered are the neighbouring cases. Each must return promptly with the OS reason.
# The control runs a valid program through the same tier.

init_missing_program() {
  begin init-missing-program
  if ! linux_helper_tier; then
    not_applicable "$CASE" "Linux helper tiers only (fuse-userns, fuse-sudo, nfs-sudo)"
    return
  fi
  run_argv "$D/run.err" 45 "$W" /nonexistent/stoop-review-missing
  local rc=$?
  info "launcher: $(awk '/overlay/ { print; exit }' "$D/run.err" | cut -c1-160)"
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    fail "stoop did not return within 45 s after the program was refused (exit $rc)"
    evidence "$D/run.err"
  elif ! has "$D/run.err" 'No such file or directory'; then
    fail "the refusal did not carry the program's reason (exit $rc)"
    evidence "$D/run.err"
  fi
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
  run_argv "$D/run.err" 45 "$W" "$W/tool"
  local rc=$?
  info "launcher: $(awk '/overlay/ { print; exit }' "$D/run.err" | cut -c1-160)"
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    fail "stoop did not return within 45 s after the file was refused (exit $rc)"
    evidence "$D/run.err"
  elif [ -e "$W/result" ]; then
    fail "the command ran although the file is not executable"
  elif ! has "$D/run.err" 'Permission denied'; then
    fail "the refusal did not carry the file's reason (exit $rc)"
    evidence "$D/run.err"
  fi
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
    "$TIMEOUT" -k 5 45 env -u STOOP_OFF -u STOOP_FULL STOOP_DEBUG=1 \
      STOOP_OVERLAY_TIERS="$TIERS" $EXTRA "$BIN" run --root "$W" --store "$S" \
      --observer overlay --key review -- /bin/true) 2>"$D/run.err"
  local rc=$?
  info "launcher: $(awk '/overlay/ { print; exit }' "$D/run.err" | cut -c1-160)"
  chmod 0755 "$W/locked"
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    fail "stoop did not return within 45 s after the working directory was refused (exit $rc)"
    evidence "$D/run.err"
  elif ! has "$D/run.err" 'Permission denied'; then
    fail "the refusal did not carry the directory's reason (exit $rc)"
    evidence "$D/run.err"
  fi
  finish
}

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

# Item 1b: the rootless tier inside a container. The container is Docker with the
# seccomp and AppArmor restrictions relaxed, as the other fleet runs. The first case
# shows the kernel refusal without stoop; the second is the stoop run; the control
# shows the namespaces work when no proc is mounted.

container_proc_refused() {
  begin container-proc-mount-refused
  if [ "$TIER" != container ]; then
    not_applicable "$CASE" "container tier only"
    return
  fi
  printf '%s\n' 'unshare -U --map-user="$(id -u)" --map-group="$(id -g)" -m -p -f sh -c '"'"'mount -t proc proc /proc; echo mount-proc exit=$?'"'"'' > "$D/fact.sh"
  docker_sh fact.sh > "$D/fact.out" 2> "$D/fact.err"
  info "$(tail -n 1 "$D/fact.out" 2>/dev/null)"
  if has "$D/fact.out" 'mount-proc exit=0'; then
    fail "mount proc succeeded inside the container, so the refusal did not reproduce"
  elif ! has "$D/fact.out" 'mount-proc exit=[1-9]'; then
    fail "the namespace probe printed no result"
    evidence "$D/fact.err"
  fi
  finish
}

container_control_namespaces() {
  begin control-container-namespaces-run
  if [ "$TIER" != container ]; then
    not_applicable "$CASE" "container tier only"
    return
  fi
  printf '%s\n' 'unshare -U --map-user="$(id -u)" --map-group="$(id -g)" -m -p -f sh -c '"'"'echo namespaces-ok'"'"'' > "$D/control.sh"
  docker_sh control.sh > "$D/control.out" 2> "$D/control.err"
  if ! has "$D/control.out" '^namespaces-ok$'; then
    fail "user, mount and PID namespaces did not run in the container"
    evidence "$D/control.err"
  fi
  finish
}

container_run_hang() {
  begin container-run-does-not-hang
  if [ "$TIER" != container ]; then
    not_applicable "$CASE" "container tier only"
    return
  fi
  printf 'container input\n' > "$W/input.txt"
  printf '%s\n' "STOOP_OVERLAY_TIERS=fuse-userns STOOP_DEBUG=1 timeout 30 stoop run --root /w --store /d/store --observer overlay --key k -- sh -c 'echo STARTED; cat input.txt'" > "$D/run.sh"
  docker_sh run.sh > "$D/run.out" 2> "$D/run.err"
  local rc=$?
  if [ "$rc" -eq 124 ]; then
    fail "stoop did not start the command within 30 s inside the container (exit 124)"
    evidence "$D/run.err"
  elif ! has "$D/run.out" '^STARTED$'; then
    fail "the command did not run inside the container (exit $rc)"
    evidence "$D/run.err"
  fi
  if has "$D/run.err" 'tier=fuse-userns'; then
    info "the fuse-userns tier started its mount before the failure"
  fi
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
  if [ "$TIER" = macos ] || [ "$TIER" = container ]; then
    not_applicable "$CASE" "Linux stoop tiers only; the macOS case below covers macOS"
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
  if [ "$(first_state "$D/first.err")" = other ]; then
    not_applicable "$CASE" "first run neither recorded nor refused: $(tail -n 1 "$D/first.err" | cut -c1-120)"
    return
  fi
  run_stoop "$D/second.err" 120 "$script"
  if has "$D/second.err" '^stoop: skip '; then
    fail "the second run reused a proof while a process started by the first run was still running"
    evidence "$D/first.err"
  fi
  finish
}

control_descendant_free() {
  begin control-descendant-free-run-skips
  if [ "$TIER" = container ]; then
    not_applicable "$CASE" "stoop runs in the container tier are covered by container-run-does-not-hang"
    return
  fi
  run_stoop "$D/first.err" 120 'echo first > result'
  run_stoop "$D/second.err" 120 'echo first > result'
  if ! has "$D/second.err" '^stoop: skip '; then
    fail "an unchanged run without descendants was not reused"
    evidence "$D/second.err"
  fi
  finish
}

echo "probe: $("$BIN" --version 2>/dev/null | head -n 1) rev=$(git rev-parse --short HEAD 2>/dev/null || echo unknown) tier=$TIER host=$(uname -sm)"

if [ "$TIER" = container ]; then
  if ! command -v docker >/dev/null 2>&1; then
    echo "FAIL harness docker is not installed"
    exit 1
  fi
  container_proc_refused
  container_control_namespaces
  container_run_hang
else
  inherited_stdin
  control_inherited_stdin
  inherited_stdout
  control_inherited_stdout
  inherited_fd3
  control_inherited_fd3
  inherited_directory_stdin
  control_stdin_devnull
  control_no_reply_tier
  no_reply_mount
  control_fuse_first
  no_reply_falls_through
  control_init_direct
  init_missing_program
  init_not_executable
  init_cwd_locked
  guard_death
  control_fuse_host
  descendant_outlives_linux
  descendant_outlives_macos
  control_descendant_free
fi

echo "overall: $([ "$failed" -eq 0 ] && echo PASS || echo FAIL) tier=$TIER"
exit "$failed"

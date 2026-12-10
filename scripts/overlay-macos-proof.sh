#!/usr/bin/env bash
# Exercise recording, mount ownership, watchdog cleanup, and stale mount repair.
set -euo pipefail

BIN="${1:?usage: overlay-macos-proof.sh /absolute/path/to/stoop}"
case "$BIN" in /*) ;; *) echo "binary path must be absolute" >&2; exit 2 ;; esac
# Action setup can export STOOP_NO_RECORD and other controls into later steps.
# This proof owns its store and must exercise recording regardless of those settings.
for name in "${!STOOP_@}"; do unset "$name"; done
T=$(mktemp -d /tmp/stoop-macos-proof.XXXXXXXX)
T=$(cd "$T" && pwd -P)
export HOME="$T/home" TMPDIR="$T/tmp"
export PATH="/usr/bin:/bin:/usr/sbin:/sbin:$HOME/.cargo/bin"
export STOOP_SHIMS=off
mkdir -p "$HOME/.cargo/bin" "$TMPDIR" "$T/one" "$T/two"
W1="$T/one"
W2="$T/two"
OWNER="" WATCHDOG="" CHILD=""

own_mounts() { mount | grep -F " on $T/" || true; }
cleanup() {
  local rc=$?
  trap - EXIT
  for pid in "$WATCHDOG" "$OWNER" "$CHILD"; do
    if [[ -n "$pid" ]]; then kill -KILL "$pid" 2>/dev/null || true; fi
  done
  if [[ -n "$OWNER" ]]; then wait "$OWNER" 2>/dev/null || true; fi
  "$BIN" --version >/dev/null 2>&1 || true
  if [[ -n "$(own_mounts)" ]]; then
    echo "FAIL cleanup: mounts remain under $T" >&2
    own_mounts >&2
    echo "Evidence retained at $T" >&2
    exit 1
  fi
  rm -rf "$T"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

die() { echo "FAIL $*" >&2; exit 1; }
contains() { grep -Fq "$2" "$1" || { cat "$1" >&2; die "$3: expected $2"; }; }
assert_clean() {
  local label=$1 dir
  if [[ -n "$(own_mounts)" ]]; then own_mounts >&2; die "$label left a test mount"; fi
  if mount | grep '127[.]0[.]0[.]1'; then die "$label left a loopback mount"; fi
  for dir in "$TMPDIR"/stoop-*; do
    [[ ! -e "$dir" ]] || die "$label left socket directory $dir"
  done
  echo "PASS $label: mounts and socket directories clean"
}
run_expected() {
  local label=$1 expected=$2 root=$3 store=$4 key=$5
  shift 5
  local out="$T/$label.out"
  # exec: a subshell left waiting in the checkout would make the overlay stand down.
  (cd "$root" && STOOP_STORE="$store" exec "$BIN" run --root "$root" --observer overlay --key "$key" -- "$@") >"$out" 2>&1 || {
    cat "$out" >&2
    die "$label failed"
  }
  contains "$out" "$expected" "$label"
  assert_clean "$label"
}
wait_ready() {
  local ready=$1 out=$2
  for ((i=0; i<200; i++)); do
    [[ -s "$ready" ]] && return 0
    if ! kill -0 "$OWNER" 2>/dev/null; then cat "$out" >&2; die "owner exited before command started"; fi
    sleep 0.05
  done
  cat "$out" >&2
  die "command did not start"
}
wait_clean() {
  local label=$1
  for ((i=0; i<100; i++)); do
    if [[ -z "$(own_mounts)" ]]; then
      for ((j=0; j<40; j++)); do
        local leftover=0 dir
        for dir in "$TMPDIR"/stoop-*; do [[ ! -e "$dir" ]] || leftover=1; done
        [[ $leftover == 0 ]] && { assert_clean "$label"; return; }
        sleep 0.05
      done
      break
    fi
    sleep 0.1
  done
  own_mounts >&2
  die "$label was not cleaned within 10 seconds"
}
start_long_run() {
  local root=$1 store=$2 key=$3 ready=$4 release=$5 out=$6
  (cd "$root" && exec env STOOP_STORE="$store" "$BIN" run --root "$root" --observer overlay --key "$key" -- /bin/sh -c \
    '/bin/cat in >/dev/null; printf "%s\n" "$$" > "$1"; while [ ! -e "$2" ]; do /bin/sleep 0.1; done' \
    sh "$ready" "$release") >"$out" 2>&1 &
  OWNER=$!
  wait_ready "$ready" "$out"
  CHILD=$(cat "$ready")
}

echo input-one > "$W1/in"
echo input-two > "$W2/in"
echo unused-one > "$W1/unused"
printf 'all:\n\tcat in > out\n' > "$W1/Makefile"
# Owner rule on NFS. macOS has only the NFS tier, and git writes its objects read-only. A file
# created 0444 through a truncating redirect, or through an exclusive create, takes its write from
# its owner, and git commits its bytes. Each case runs natively, then observed; the results must match.
owner_rule_case() {
  local label=$1 command=$2 native="$T/owner-$1.native" root="$T/owner-$1"
  rm -rf "$native" "$root"
  mkdir -p "$native" "$root"
  for dir in "$native" "$root"; do
    git -C "$dir" init -q .
    git -C "$dir" config user.email proof@example.invalid
    git -C "$dir" config user.name proof
  done
  (cd "$native" && bash -c "$command") >"$T/$label.native.out" 2>&1 || {
    cat "$T/$label.native.out" >&2
    die "$label: the native run failed"
  }
  local out="$T/$label.out"
  (cd "$root" && STOOP_STORE="$T/store-$label" exec "$BIN" run --root "$root" --observer overlay --key "$label" -- bash -c "$command") >"$out" 2>&1 || {
    cat "$out" >&2
    die "$label: the observed run failed"
  }
  for file in result content; do
    cmp -s "$root/$file" "$native/$file" || die "$label: observed $file differs from the native run"
  done
  assert_clean "$label"
  echo "PASS $label: 0444 file created, written and committed under the NFS overlay, matching the native run"
}
owner_rule_case owner-0444-truncating-redirect '(umask 222; printf abc > obj) && git add obj && git -c commit.gpgsign=false commit -q -m proof && git log --format=%s -1 > result && cat obj > content'
owner_rule_case owner-0444-exclusive-create '(umask 222; set -C; printf abc > obj) && git add obj && git -c commit.gpgsign=false commit -q -m proof && git log --format=%s -1 > result && cat obj > content'

run_expected record 'stoop: recorded ' "$W1" "$T/store-one" ordinary /usr/bin/make
run_expected skip 'skip ordinary' "$W1" "$T/store-one" ordinary /usr/bin/make
printf 'input-one-changed\n' > "$W1/in"
run_expected changed-input 'stoop: recorded ' "$W1" "$T/store-one" ordinary /usr/bin/make
run_expected changed-input-skip 'skip ordinary' "$W1" "$T/store-one" ordinary /usr/bin/make
printf 'unused-content-changed\n' > "$W1/unused"
run_expected unread-change 'skip ordinary' "$W1" "$T/store-one" ordinary /usr/bin/make

start_long_run "$W1" "$T/store-kill" killed "$T/kill-ready" "$T/kill-release" "$T/kill.out"
kill -KILL "$OWNER"
wait "$OWNER" 2>/dev/null || true
OWNER=""
wait_clean sigkill-owner
if kill -0 "$CHILD" 2>/dev/null; then die "command survived owner SIGKILL"; fi
CHILD=""

start_long_run "$W1" "$T/store-stale" stale "$T/stale-ready" "$T/stale-release" "$T/stale.out"
WATCHDOG=$(ps -axo pid=,args= | awk -v exe="$BIN" -v tmp="$TMPDIR/" '$2 == exe && $3 == "__overlay_guard" && index($0, tmp) {print $1}')
[[ "$WATCHDOG" =~ ^[0-9]+$ ]] || die "could not identify the watchdog for the test socket"
# A stopped owner cannot remove the mounts itself in the instant before it is killed.
kill -STOP "$OWNER"
kill -KILL "$WATCHDOG" "$OWNER"
wait "$OWNER" 2>/dev/null || true
OWNER="" WATCHDOG=""
kill -KILL "$CHILD" 2>/dev/null || true
CHILD=""
[[ -n "$(own_mounts)" ]] || die "killing the watchdog did not leave a stale mount"
"$BIN" --version >"$T/recovery.out" 2>&1 || { cat "$T/recovery.out" >&2; die "stale mount recovery failed"; }
wait_clean stale-recovery

guard_pid() {
  ps -axo pid=,args= | awk -v exe="$BIN" -v tmp="$TMPDIR/" '$2 == exe && $3 == "__overlay_guard" && index($0, tmp) {print $1}'
}

# A stale mount is repaired even when its socket directory is gone and the repairing
# stoop uses another temporary directory.
start_long_run "$W1" "$T/store-orphan" orphan "$T/orphan-ready" "$T/orphan-release" "$T/orphan.out"
WATCHDOG=$(guard_pid)
[[ "$WATCHDOG" =~ ^[0-9]+$ ]] || die "could not identify the guard for the orphan run"
kill -STOP "$OWNER"
kill -KILL "$WATCHDOG" "$OWNER"
wait "$OWNER" 2>/dev/null || true
OWNER="" WATCHDOG=""
kill -KILL "$CHILD" 2>/dev/null || true
CHILD=""
[[ -n "$(own_mounts)" ]] || die "killing the guard did not leave a stale mount"
rm -rf "$TMPDIR"/stoop-*
mkdir -p "$T/other-tmp"
TMPDIR="$T/other-tmp" "$BIN" --version >"$T/orphan-recovery.out" 2>&1 || {
  cat "$T/orphan-recovery.out" >&2; die "repair without a socket directory failed";
}
wait_clean stale-without-socket

# When only the guard dies, the owner stops the command and removes the mounts itself.
start_long_run "$W1" "$T/store-guard" guardless "$T/guard-ready" "$T/guard-release" "$T/guard.out"
WATCHDOG=$(guard_pid)
[[ "$WATCHDOG" =~ ^[0-9]+$ ]] || die "could not identify the guard for the guardless run"
kill -KILL "$WATCHDOG"
WATCHDOG=""
for ((i=0; i<150; i++)); do
  kill -0 "$OWNER" 2>/dev/null || break
  sleep 0.1
done
if kill -0 "$OWNER" 2>/dev/null; then cat "$T/guard.out" >&2; die "owner kept running after its guard died"; fi
rc=0
wait "$OWNER" || rc=$?
OWNER=""
[[ $rc -ne 0 ]] || { cat "$T/guard.out" >&2; die "owner reported success after its guard died"; }
if grep -Eq '^stoop: recorded ' "$T/guard.out"; then cat "$T/guard.out" >&2; die "a proof was recorded without a guard"; fi
wait_clean guard-killed
if kill -0 "$CHILD" 2>/dev/null; then die "command survived the death of its guard"; fi
CHILD=""

# When the direct unmount is refused, Disk Arbitration removes the mounts.
STOOP_TEST_OVERLAY_UMOUNT_REFUSED=1 run_expected refused-unmount 'stoop: recorded ' "$W1" "$T/store-refused" refused /usr/bin/make

# A shell waiting in the checkout would lose its working folder to the mount, so the
# overlay stands down, the command still runs, and the shell carries on afterwards.
(cd "$W1" && STOOP_STORE="$T/store-waiting" "$BIN" run --root "$W1" --observer overlay --key waiting -- \
  /bin/sh -c 'printf "run\n" >> "$1"' sh "$T/waiting-runs" && /bin/cat in) >"$T/waiting.out" 2>&1 || {
    cat "$T/waiting.out" >&2; die "a shell waiting in the checkout lost its working folder";
  }
contains "$T/waiting.out" 'is working in' waiting-shell
contains "$T/waiting.out" 'running without a proof' waiting-shell
contains "$T/waiting.out" input-one-changed waiting-shell
[[ $(wc -l < "$T/waiting-runs" | tr -d ' ') == 1 ]] || die "the command did not run exactly once beside a waiting shell"
assert_clean waiting-shell

# The owner dies while the guard is about to start the command. The command lives in the
# checkout, so starting it needs the server. A guard that makes that start itself waits
# on the dead mount for good and never removes it.
printf '#!/bin/sh\nprintf "ran\\n" > "$1"\n' > "$W1/start.sh"
chmod +x "$W1/start.sh"
(cd "$W1" && exec env STOOP_STORE="$T/store-start" STOOP_DEBUG=1 STOOP_TEST_OVERLAY_SPAWN_DELAY_MS=2000 \
  "$BIN" run --root "$W1" --observer overlay --key starting -- \
  "$W1/start.sh" "$T/start-ran") >"$T/start.out" 2>&1 &
OWNER=$!
for ((i=0; i<200; i++)); do
  grep -Fq 'overlay starting command' "$T/start.out" && break
  kill -0 "$OWNER" 2>/dev/null || { cat "$T/start.out" >&2; die "owner exited before the command start"; }
  sleep 0.05
done
grep -Fq 'overlay starting command' "$T/start.out" || { cat "$T/start.out" >&2; die "guard never reached the command start"; }
kill -KILL "$OWNER"
wait "$OWNER" 2>/dev/null || true
OWNER=""
wait_clean owner-died-during-start
sleep 3
[[ ! -e "$T/start-ran" ]] || die "command started after its owner died"
[[ -z "$(guard_pid)" ]] || die "guard kept running after its owner died"
echo "PASS owner-died-during-start: command never started and the guard exited"

start_long_run "$W1" "$T/store-active" active "$T/active-ready" "$T/active-release" "$T/active.out"
# Tool folders are not observed. Only the checkout is mounted, so a run in another checkout
# shares nothing with the active one and records beside it; a second run in the same
# checkout still finds the root locked and runs without a proof.
if own_mounts | grep -Fq " on $HOME/.cargo "; then own_mounts >&2; die "a tool folder was mounted"; fi
for variant in same-root other-checkout; do
  root="$W1"
  [[ "$variant" == same-root ]] || root="$W2"
  out="$T/$variant.out"
  # exec: a subshell left waiting in the checkout would make the overlay stand down.
  (cd "$root" && STOOP_STORE="$T/store-$variant" exec "$BIN" run --root "$root" --observer overlay --key "$variant" -- \
    /bin/sh -c '/bin/cat in >/dev/null; printf "run\n" >> "$1"' sh "$T/$variant-runs") >"$out" 2>&1 || {
      cat "$out" >&2; die "$variant failed beside an active run";
    }
  if [[ "$variant" == same-root ]]; then
    contains "$out" 'running without a proof' "$variant"
    contains "$out" 'cannot lock overlay root' "$variant"
  else
    contains "$out" 'stoop: recorded ' "$variant"
    if grep -Fq 'cannot lock overlay root' "$out"; then
      cat "$out" >&2; die "$variant shared a lock with another checkout"
    fi
  fi
  [[ $(wc -l < "$T/$variant-runs" | tr -d ' ') == 1 ]] || die "$variant command did not run exactly once"
  kill -0 "$OWNER" 2>/dev/null || die "$variant interrupted the first owner"
  own_mounts | grep -Fq " on $W1 " || die "$variant removed the first checkout mount"
  if own_mounts | grep -Fq " on $W2 "; then own_mounts >&2; die "$variant left a mount on the second checkout"; fi
  echo "PASS $variant: the first run's mount stayed in place"
done
: > "$T/active-release"
wait "$OWNER" || { cat "$T/active.out" >&2; die "active run failed"; }
OWNER="" CHILD=""
contains "$T/active.out" 'stoop: recorded ' 'active run'
assert_clean active-run
run_expected same-root-after 'stoop: recorded ' "$W1" "$T/store-same-root" same-root \
  /bin/sh -c '/bin/cat in >/dev/null; printf "run\n" >> "$1"' sh "$T/same-root-runs"
[[ $(wc -l < "$T/same-root-runs" | tr -d ' ') == 2 ]] || die "same-root did not run once after the lock was released"
# The proof recorded beside the active run is reused, and a change in a tool folder is not an input.
printf 'new-tool\n' > "$HOME/.cargo/bin/unused-tool"
run_expected other-checkout-after 'skip other-checkout' "$W2" "$T/store-other-checkout" other-checkout \
  /bin/sh -c '/bin/cat in >/dev/null; printf "run\n" >> "$1"' sh "$T/other-checkout-runs"
[[ $(wc -l < "$T/other-checkout-runs" | tr -d ' ') == 1 ]] || die "other-checkout ran again although its proof was recorded"

cat > "$T/held.pl" <<'PERL'
use strict;
use warnings;
use POSIX qw(setsid);
setsid() >= 0 or die "setsid: $!";
open(my $held, '<', $ARGV[0]) or die "open: $!";
chdir('/') or die "chdir: $!";
open(my $ready, '>', $ARGV[1]) or die "ready: $!";
print $ready "$$\n";
close($ready);
if ($ARGV[3] eq 'write') {
  my $deadline = time() + 60;
  while (!-s $ARGV[5] && time() < $deadline) {
    select(undef, undef, undef, 0.005);
  }
  die "timed out waiting for guard end timestamp" unless -s $ARGV[5];
  open(my $out, '>', $ARGV[4]) or die "write: $!";
  print $out "late\n";
  close($out);
  select(undef, undef, undef, 0.3);
} else {
  select(undef, undef, undef, $ARGV[2]);
}
PERL

if sudo -n true 2>/dev/null; then
  for kind in detached root-30 root-write root-read; do
    root="$T/holder-$kind"
    store="$T/holder-store-$kind"
    ready="$T/holder-$kind.ready"
    ended="$T/holder-$kind.ended"
    out="$T/holder-$kind.out"
    mkdir -p "$root" "$store"
    printf 'input\n' > "$root/config"
    prefix=""
    duration=0.3
    action=read
    ended_env=""
    [[ "$kind" == detached ]] && duration=30
    [[ "$kind" == root-30 ]] && duration=30
    [[ "$kind" == root-* ]] && prefix='sudo -n'
    if [[ "$kind" == root-write ]]; then
      action=write
      ended_env="STOOP_TEST_OVERLAY_ENDED_PATH=$ended"
    fi
    script="$prefix perl '$T/held.pl' '$root/config' '$ready' '$duration' '$action' '$root/late.txt' '$ended' & i=0; while [ ! -s '$ready' ] && [ \$i -lt 100 ]; do sleep .01; i=\$((i + 1)); done; test -s '$ready' && echo first > result"
    (cd "$root" && exec env STOOP_STORE="$store" ${ended_env:+"$ended_env"} "$BIN" run --root "$root" --observer overlay --key "$kind" -- /bin/sh -c "$script") >"$out" 2>&1 || {
      cat "$out" >&2; die "$kind command failed";
    }
    [[ ! -s "$ready" ]] || sudo -n kill "$(cat "$ready")" 2>/dev/null || true
    case "$kind" in
      detached)
        contains "$out" 'stoop: not recorded: the checkout is still in use after the command ended' "$kind"
        if ! grep -Eq '^stoop: held open by: (.+, )?perl \(pid [0-9]+\)' "$out"; then
          cat "$out" >&2; die "$kind: expected the perl holder";
        fi
        ;;
      root-30)
        contains "$out" 'stoop: not recorded: the checkout is still in use after the command ended' "$kind"
        if ! grep -Eq '^stoop: held open by(: .+| a process this user cannot see)$' "$out"; then
          cat "$out" >&2; die "$kind: expected a holder description";
        fi
        ;;
      root-write) contains "$out" 'stoop: not recorded: a request to change the checkout finished after the command ended' "$kind" ;;
      root-read) contains "$out" 'stoop: recorded ' "$kind" ;;
    esac
    assert_clean "$kind"
  done
elif [[ -n "${GITHUB_ACTIONS:-}" ]]; then
  die 'macOS holder controls require passwordless sudo in GitHub Actions'
else
  echo 'N/A macOS holder controls: passwordless sudo unavailable'
fi

echo 'PASS macOS overlay proof'

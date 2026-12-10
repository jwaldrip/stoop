#!/usr/bin/env bash
# Exercise overlay parity on Linux without changing a shared system.
# Usage: overlay-parity-proof.sh <stoop-binary>
set -u
umask 022

BIN="$1"
T="$(mktemp -d "${RUNNER_TEMP:-/tmp}/overlay-parity.XXXXXX")"
fail=0
case_fail=0
noise=0
race_pid=

# The EXIT trap invokes this function.
# shellcheck disable=SC2329
cleanup() {
  if [ -n "$race_pid" ] && kill -0 "$race_pid" 2>/dev/null; then
    kill "$race_pid" 2>/dev/null || true
    wait "$race_pid" 2>/dev/null || true
  fi
  rm -rf -- "$T"
}
trap cleanup EXIT

bad() {
  echo "FAIL $1"
  fail=1
  case_fail=1
  if [ "${2:-}" ] && [ -f "$2" ]; then cat "$2"; fi
}

check_log() {
  if ! grep -Eq "$3" "$2"; then
    bad "$1 (expected: $3)" "$2"
  fi
}

check_noise() {
  if grep -qF 'mounted NFS' "$1"; then
    bad "unexpected mount message in $1" "$1"
    noise=1
  fi
}

end_case() {
  if [ "$case_fail" -eq 0 ]; then echo "PASS $1"; fi
  case_fail=0
}

run_once() {
  local name="$1" iteration="$2" command="$3"
  local base="$T/$name" output="$T/$name/$iteration"
  (cd "$base/work" && env -u STOOP_DEBUG -u STOOP_OFF -u STOOP_FULL \
    "$BIN" run --root "$base/work" --store "$base/store" --observer overlay \
    --key parity -- /bin/sh -c "$command") >"$output.stdout" 2>"$output.stderr"
  local rc=$?
  if [ "$rc" -ne 0 ]; then bad "$name run $iteration exited $rc" "$output.stderr"; fi
  check_noise "$output.stderr"
}

for name in symlink executable tar child-chmod remove ignored chmod external; do
  mkdir -p "$T/$name/work" "$T/$name/store"
done
printf 'old\n' > "$T/symlink/work/target"
printf '#!/bin/sh\n' > "$T/executable/work/run.sh"
chmod +x "$T/executable/work/run.sh"
printf 'native\n' > "$T/executable/native.sh"
ln -s target "$T/symlink/work/link"
mkdir -p "$T/tar/work/source/sub" "$T/tar/work/existing"
printf 'archive input\n' > "$T/tar/work/source/sub/file"
tar -cf "$T/tar/work/a.tar" -C "$T/tar/work/source" . || bad 'prepare archive'
mkdir -p "$T/child-chmod/work/out" "$T/chmod/work/out"
mkdir -p "$T/remove/work/existing_tree/sub"
printf 'old\n' > "$T/remove/work/existing_tree/sub/file"
printf 'report.xml\n' > "$T/ignored/work/.stoopignore"
# Let the initial directory identities age before recording.
sleep 2

run_once symlink 1 'echo x > link'
check_log 'symlink first run recorded' "$T/symlink/1.stderr" '^stoop: recorded '
run_once symlink 2 'echo x > link'
check_log 'symlink second run recorded or skipped' "$T/symlink/2.stderr" '^stoop: (recorded |skip parity:)'
if [ "$(cat "$T/symlink/work/target")" != x ]; then bad 'symlink target content'; fi
end_case 'existing symlink CREATE'

run_once executable 1 'echo y > run.sh; echo y > new.sh'
check_log 'executable first run recorded' "$T/executable/1.stderr" '^stoop: recorded '
run_once executable 2 'echo y > run.sh; echo y > new.sh'
check_log 'executable second run recorded or skipped' "$T/executable/2.stderr" '^stoop: (recorded |skip parity:)'
if [ ! -x "$T/executable/work/run.sh" ]; then bad 'existing executable lost its mode'; fi
if [ "$(cat "$T/executable/work/run.sh" 2>/dev/null)" != y ]; then bad 'existing executable content'; fi
if [ "$(stat -c %a "$T/executable/native.sh" 2>/dev/null)" != 644 ] ||
  [ "$(stat -c %a "$T/executable/work/new.sh" 2>/dev/null)" != 644 ]; then
  bad 'new file mode differs from native 0644'
fi
end_case 'existing executable mode and new-file control'

run_once tar 1 'tar -xf a.tar -C existing'
check_log 'tar first run recorded' "$T/tar/1.stderr" '^stoop: recorded '
run_once tar 2 'tar -xf a.tar -C existing'
check_log 'tar second run skipped' "$T/tar/2.stderr" '^stoop: skip parity:'
if [ "$(cat "$T/tar/work/existing/sub/file" 2>/dev/null)" != 'archive input' ]; then bad 'tar extracted content'; fi
end_case 'tar extraction into existing directory'

run_once child-chmod 1 'echo x > out/f && chmod 750 out'
check_log 'child-chmod first run recorded' "$T/child-chmod/1.stderr" '^stoop: recorded '
run_once child-chmod 2 'echo x > out/f && chmod 750 out'
check_log 'child-chmod second run recorded or skipped' "$T/child-chmod/2.stderr" '^stoop: (recorded |skip parity:)'
if [ "$(cat "$T/child-chmod/work/out/f" 2>/dev/null)" != x ]; then bad 'created child content'; fi
if [ "$(stat -c %a "$T/child-chmod/work/out" 2>/dev/null)" != 750 ]; then bad 'created child directory mode'; fi
end_case 'create child then chmod directory'

run_once remove 1 'rm -rf existing_tree'
check_log 'remove first run recorded' "$T/remove/1.stderr" '^stoop: recorded '
run_once remove 2 'rm -rf existing_tree'
check_log 'remove second run skipped' "$T/remove/2.stderr" '^stoop: skip parity:'
if [ -e "$T/remove/work/existing_tree" ]; then bad 'removed tree still exists'; fi
end_case 'remove existing tree'

run_once ignored 1 'echo ignored > report.xml'
check_log 'ignored first run recorded' "$T/ignored/1.stderr" '^stoop: recorded '
if [ "$(cat "$T/ignored/work/report.xml" 2>/dev/null)" != ignored ]; then bad 'ignored output content'; fi
rm -f "$T/ignored/work/report.xml"
run_once ignored 2 'echo ignored > report.xml'
check_log 'ignored second run skipped' "$T/ignored/2.stderr" '^stoop: skip parity:'
if [ -e "$T/ignored/work/report.xml" ]; then bad 'ignored output was recreated'; fi
end_case 'ignored output stays omitted'

run_once chmod 1 'chmod 750 out'
check_log 'chmod first run recorded' "$T/chmod/1.stderr" '^stoop: recorded '
run_once chmod 2 'chmod 750 out'
check_log 'chmod second run skipped' "$T/chmod/2.stderr" '^stoop: skip parity:'
if [ "$(stat -c %a "$T/chmod/work/out" 2>/dev/null)" != 750 ]; then bad 'chmod-only directory mode'; fi
end_case 'chmod-only control'

for iteration in 1 2; do
  base="$T/external"
  ready="$base/ready-$iteration"
  done_file="$base/done-$iteration"
  output="$base/$iteration"
  host_wide=0
  printf 'initial\n' > "$base/work/input"
  # The observed shell expands the barrier variables.
  # shellcheck disable=SC2016
  (cd "$base/work" && exec env -u STOOP_DEBUG -u STOOP_OFF -u STOOP_FULL \
    STOOP_PARITY_READY="$ready" STOOP_PARITY_DONE="$done_file" \
    "$BIN" run --root "$base/work" --store "$base/store" --observer overlay \
    --key parity -- /bin/sh -c 'cat input >/dev/null; : > "$STOOP_PARITY_READY"; while [ ! -e "$STOOP_PARITY_DONE" ]; do sleep 0.05; done; printf "inside\n" > input') \
    >"$output.stdout" 2>"$output.stderr" &
  race_pid=$!
  for _ in $(seq 1 400); do
    [ -e "$ready" ] && break
    kill -0 "$race_pid" 2>/dev/null || break
    sleep 0.05
  done
  if [ ! -e "$ready" ]; then
    bad "external control run $iteration did not reach the read barrier" "$output.stderr"
    kill "$race_pid" 2>/dev/null || true
  else
    # Risk 4: fuse-host records same-user writers through its host-wide mount.
    if awk -v root="$base/work" '$5 == root && / - fuse\.stoop / { found = 1 } END { exit !found }' /proc/self/mountinfo; then
      host_wide=1
      printf 'written only by the outside process\n' > "$base/work/outside-only"
    fi
    printf 'outside change with a different size\n' > "$base/work/input"
    : > "$done_file"
  fi
  wait "$race_pid"
  rc=$?
  race_pid=
  if [ "$rc" -ne 0 ]; then bad "external control run $iteration exited $rc" "$output.stderr"; fi
  check_noise "$output.stderr"
  if [ "$host_wide" -eq 1 ]; then
    check_log "host-wide control run $iteration recorded" "$output.stderr" '^stoop: recorded '
    if jq -e '[.proofs[0].outputs[] | select(.path == "outside-only")] | length == 1' \
      "$base/store/proofs/parity.json" >/dev/null; then
      echo "PASS host-wide writer went through the mount and its output was recorded"
    else
      bad "host-wide control run $iteration omitted the outside writer's output" "$output.stderr"
    fi
  else
    check_log "external control run $iteration refused" "$output.stderr" '^stoop: not recorded:'
    check_log "external control run $iteration reason" "$output.stderr" 'overlay input changed before write|changed while the command ran'
    if grep -Eq 'overlay input changed before write|changed while the command ran' "$output.stderr"; then
      grep -Em1 'overlay input changed before write|changed while the command ran' "$output.stderr"
    fi
  fi
done
if [ "$host_wide" -eq 1 ]; then
  end_case 'host-wide outside writer is recorded'
else
  end_case 'outside change before write is refused'
fi

if [ "$noise" -eq 0 ]; then echo 'PASS no mounted NFS message without STOOP_DEBUG'; fi
echo "overall: $([ "$fail" -eq 0 ] && echo PASS || echo FAIL)"
exit "$fail"

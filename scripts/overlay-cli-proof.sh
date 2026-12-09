#!/usr/bin/env bash
# CLI proof for `stoop run --observer overlay` on Linux (CI). Usage: overlay-cli-proof.sh <stoop-binary>
# Asserts: record, skip, a changed recorded input reruns and records, an unread change still skips,
# SIGKILL of stoop leaves no mount and no helper behind, and no 127.0.0.1 NFS mount is left in mountinfo.
set -u
BIN="$1"
T="$(mktemp -d "${RUNNER_TEMP:-/tmp}/overlay-cli.XXXXXX")"
W="$T/work"
mkdir -p "$W"
printf 'input-version-one\n' > "$W/in"
printf 'unused-version-one\n' > "$W/unused"
printf 'all:\n\t@echo overlay-cli-command-executed\n\tcat in > out\n' > "$W/Makefile"
sleep 2
fail=0
check() { # check <label> <command output file> <expected substring>
  if grep -qF "$3" "$2"; then echo "PASS $1"; else echo "FAIL $1 (expected: $3)"; cat "$2"; fail=1; fi
}
mounts_left() { grep -c "127.0.0.1" /proc/self/mountinfo || true; }
run() { # run <label> <expected> -- stoop args...
  local label="$1" expect="$2"; shift 2
  local out="$T/$label.out"
  (cd "$W" && "$BIN" run --root "$W" --observer overlay --key ci -- make) > "$out" 2>&1
  local rc=$?
  echo "--- $label exit=$rc"
  if [ "$rc" -ne 0 ]; then echo "FAIL $label exit $rc"; cat "$out"; fail=1; fi
  check "$label" "$out" "$expect"
  if [ "$(mounts_left)" -ne 0 ]; then echo "FAIL $label: 127.0.0.1 mount left"; fail=1; fi
}

run record "recorded" 
run skip "skip ci"
printf 'input-version-two-is-longer\n' > "$W/in"; sleep 2
run rerun-and-record "recorded"
run skip-after-rerun "skip ci"
printf 'unused-version-two-is-longer\n' > "$W/unused"; sleep 2
run unread-change-still-skips "skip ci"

# A copy keeps the proof, while changing an observed tool root invalidates it.
if cp -a "$W" "$T/moved"; then
  W="$T/moved"
  run copied-checkout "skip ci"
  if grep -qF "overlay-cli-command-executed" "$T/copied-checkout.out"; then
    echo "FAIL copied checkout ran the command"
    cat "$T/copied-checkout.out"
    fail=1
  else
    echo "PASS copied checkout skipped the command"
  fi
  mkdir -p "$T/alternate-tool/bin"
  PATH="$T/alternate-tool/bin:$PATH" RUNNER_TOOL_CACHE="$T/alternate-tool" \
    run changed-tool-root "view changed"
  if awk '
    /view changed/ { changed = 1; next }
    changed && /overlay-cli-command-executed/ { ran = 1 }
    END { exit !ran }
  ' "$T/changed-tool-root.out"; then
    echo "PASS changed tool root ran the command after the view changed"
  else
    echo "FAIL changed tool root did not run the command after the view changed"
    cat "$T/changed-tool-root.out"
    fail=1
  fi
  run restored-tool-root "skip ci"
else
  echo "FAIL could not copy checkout"
  fail=1
fi

# SIGKILL of the stoop process while a command runs under the overlay.
TAG="61.$$"
(cd "$W" && exec "$BIN" run --root "$W" --observer overlay --key kill -- /bin/sleep "$TAG") > "$T/kill.out" 2>&1 &
p=$!
for _ in $(seq 1 100); do grep -q "$W" /proc/self/mountinfo && break; sleep 0.1; done
echo "--- SIGKILL stoop pid=$p"
kill -KILL "$p"
start=$(date +%s)
while grep -q "$W" /proc/self/mountinfo; do
  sleep 0.5
  [ $(( $(date +%s) - start )) -gt 20 ] && break
done
if grep -q "$W" /proc/self/mountinfo; then echo "FAIL mount under $W remains after SIGKILL"; fail=1; else echo "PASS no mount under $W after SIGKILL"; fi
sleep 2
if pgrep -f "sleep $TAG" > /dev/null; then echo "FAIL command process survived SIGKILL"; pkill -KILL -f "sleep $TAG" || true; fail=1; else echo "PASS no command process after SIGKILL"; fi
if [ "$(mounts_left)" -ne 0 ]; then echo "FAIL 127.0.0.1 mount left after SIGKILL"; fail=1; else echo "PASS no 127.0.0.1 mount after SIGKILL"; fi

echo "overall: $([ $fail -eq 0 ] && echo PASS || echo FAIL)"
exit $fail

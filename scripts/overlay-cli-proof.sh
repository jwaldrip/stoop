#!/usr/bin/env bash
# CLI proof on Linux (CI). Usage: overlay-cli-proof.sh <stoop-binary> <tier>
# Asserts: record, skip, a changed recorded input reruns and records, an unread change still skips,
# SIGKILL of stoop leaves no mount and no helper behind, and no 127.0.0.1 NFS mount is left in mountinfo.
set -u
if [ "$#" -ne 2 ]; then
  echo "usage: $0 <stoop-binary> <tier>" >&2
  exit 2
fi
BIN="$1"
TIER="$2"
export STOOP_OVERLAY_TIERS="$TIER" STOOP_DEBUG=1
T="$(mktemp -d "${RUNNER_TEMP:-/tmp}/overlay-cli.XXXXXX")"
W="$T/work"
mkdir -p "$W"
I="$T/interchange"
NOOP="$T/noop"
mkdir -p "$I" "$NOOP"
printf 'interchange input\n' > "$I/in"
printf 'input-version-one\n' > "$W/in"
printf 'unused-version-one\n' > "$W/unused"
printf 'all:\n\tcat in > out\n' > "$W/Makefile"
sleep 2
fail=0
check() { # check <label> <command output file> <expected substring>
  if grep -qF "$3" "$2"; then echo "PASS $1"; else echo "FAIL $1 (expected: $3)"; cat "$2"; fail=1; fi
}
check_tier() { # check_tier <label> <command output file>
  local label="$1" out="$2" frontend=fuse
  if [ "$STOOP_OVERLAY_TIERS" = nfs-sudo ]; then frontend=nfs; fi
  if grep -qxF "stoop: overlay frontend=$frontend tier=$STOOP_OVERLAY_TIERS" "$out"; then
    echo "PASS $label started $STOOP_OVERLAY_TIERS"
  else
    echo "FAIL requested tier $STOOP_OVERLAY_TIERS did not start ($label)"
    cat "$out"
    fail=1
  fi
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
  if ! grep -qF "stoop: skip " "$out"; then check_tier "$label" "$out"; fi
  if [ "$(mounts_left)" -ne 0 ]; then echo "FAIL $label: 127.0.0.1 mount left"; fail=1; fi
}

run_command() { # run_command <label> <expected> <root> <store> <key> <command>...
  local label="$1" expect="$2" root="$3" store="$4" key="$5"; shift 5
  local out="$T/$label.out"
  local -a environment=("PATH=$PATH" "HOME=$T/home" "XDG_CONFIG_HOME=$T/config"
    "GITHUB_OUTPUT=$GITHUB_OUTPUT" "STOOP_STORE=$store" "STOOP_DEBUG=1"
    "STOOP_OVERLAY_TIERS=$STOOP_OVERLAY_TIERS")
  if [ "${RUNNER_TOOL_CACHE+x}" ]; then
    environment+=("RUNNER_TOOL_CACHE=$RUNNER_TOOL_CACHE")
  fi
  (cd "$root" && env -i "${environment[@]}" \
    "$BIN" run --root "$root" --observer overlay --key "$key" -- "$@") > "$out" 2>&1
  local rc=$?
  echo "--- $label exit=$rc"
  if [ "$rc" -ne 0 ]; then echo "FAIL $label exit $rc"; cat "$out"; fail=1; fi
  check "$label" "$out" "$expect"
  if ! grep -qF "stoop: skip " "$out"; then check_tier "$label" "$out"; fi
  if [ "$(mounts_left)" -ne 0 ]; then echo "FAIL $label: 127.0.0.1 mount left"; fail=1; fi
}

run record "stoop: recorded "
if [ "$fail" -ne 0 ]; then exit "$fail"; fi
run skip "skip ci"
printf 'input-version-two-is-longer\n' > "$W/in"; sleep 2
run rerun-and-record "stoop: recorded "
run skip-after-rerun "skip ci"
printf 'unused-version-two-is-longer\n' > "$W/unused"; sleep 2
run unread-change-still-skips "skip ci"

# A copied checkout keeps the proof. PATH changes rerun it for environment
# reasons, while tool directories stay outside the observed view.
if cp -a "$W" "$T/moved"; then
  W="$T/moved"
  # The outputs store, which holds a proof's log, is bound to the proof store it was made for, so a
  # copy cannot replay it. This case is about the proof moving, so it runs without a log.
  STOOP_NO_OUTPUTS=1 run copied-checkout "skip ci"
  if grep -qF "cat in > out" "$T/copied-checkout.out"; then
    echo "FAIL copied checkout ran the command"
    cat "$T/copied-checkout.out"
    fail=1
  else
    echo "PASS copied checkout skipped the command"
  fi
  mkdir -p "$T/alternate-tool/bin"
  PATH="$T/alternate-tool/bin:$PATH" RUNNER_TOOL_CACHE="$T/alternate-tool" \
    run changed-path 'env `PATH` changed'
  check changed-path-command "$T/changed-path.out" "cat in > out"
  check changed-path-recorded "$T/changed-path.out" "stoop: recorded "
  if grep -qF "view changed" "$T/changed-path.out"; then
    echo "FAIL a tool directory changed the view"
    cat "$T/changed-path.out"
    fail=1
  else
    echo "PASS a tool directory did not change the view"
  fi
  STOOP_NO_OUTPUTS=1 run restored-path "skip ci"
else
  echo "FAIL could not copy checkout"
  fail=1
fi

# File commands are looked up dynamically and are outside the observed roots.
mkdir -p "$T/home" "$T/config"
GITHUB_OUTPUT="$T/github-output"
export GITHUB_OUTPUT
: > "$GITHUB_OUTPUT"
file_command='name=GITHUB_$(printf %s OUTPUT); printf "result=seen\n" >> "${!name}"; printf "file-command-executed\n"'
run_command file-command-first "not recorded: it wrote a GitHub Actions file command" \
  "$W" "$T/file-command-store" file-command /bin/bash -c "$file_command"
run_command file-command-second "not recorded: it wrote a GitHub Actions file command" \
  "$W" "$T/file-command-store" file-command /bin/bash -c "$file_command"
check file-command-first-executed "$T/file-command-first.out" "file-command-executed"
check file-command-second-executed "$T/file-command-second.out" "file-command-executed"
if [ "$(grep -c '^result=seen$' "$GITHUB_OUTPUT")" -eq 2 ]; then
  echo "PASS file-command-executed-twice"
else
  echo "FAIL file-command-executed-twice"
  cat "$GITHUB_OUTPUT"
  fail=1
fi

# Tool directories are outside the observed checkout even when on PATH.
tool_a="$T/tool-a"
tool_b="$T/tool-b"
mkdir -p "$tool_a/bin" "$tool_b/bin"
printf 'tool input one\n' > "$tool_a/bin/tool-input"
tool_path="$tool_a/bin:$tool_b/bin:$PATH"
PATH="$tool_path" RUNNER_TOOL_CACHE="$tool_a" \
  run_command tool-root-record "stoop: recorded " "$I" "$T/tool-store" tool-root \
  /bin/sh -c 'cat in "$1" >/dev/null' sh "$tool_a/bin/tool-input"
printf 'tool input changed\n' > "$tool_a/bin/tool-input"
PATH="$tool_path" RUNNER_TOOL_CACHE="$tool_a" \
  run_command tool-file-still-skips "stoop: skip tool-root:" "$I" "$T/tool-store" tool-root \
  /bin/sh -c 'cat in "$1" >/dev/null' sh "$tool_a/bin/tool-input"
PATH="$tool_path" RUNNER_TOOL_CACHE="$tool_b" \
  run_command tool-root-still-skips "stoop: skip tool-root:" "$I" "$T/tool-store" tool-root \
  /bin/sh -c 'cat in "$1" >/dev/null' sh "$tool_a/bin/tool-input"
for label in tool-file-still-skips tool-root-still-skips; do
  if grep -qF "view changed" "$T/$label.out"; then
    echo "FAIL $label reported a changed view"
    cat "$T/$label.out"
    fail=1
  else
    echo "PASS $label did not change the view"
  fi
done

# An unrelated external write must remain cacheable.
control='printf x >> "$1"; printf "control-executed\n"'
run_command external-write-record "stoop: recorded " \
  "$W" "$T/control-store" control /bin/sh -c "$control" sh "$T/unrelated"
run_command external-write-skip "stoop: skip control:" \
  "$W" "$T/control-store" control /bin/sh -c "$control" sh "$T/unrelated"
if [ "$(cat "$T/unrelated" 2>/dev/null)" = x ]; then
  echo "PASS external-write-executed-once"
else
  echo "FAIL external-write-executed-once"
  fail=1
fi

# The selected frontend must be recorded, and both frontends must reuse each
# other's proofs without launching the command again.
fuse_tier="$TIER"
if [ "$fuse_tier" = nfs-sudo ]; then fuse_tier=fuse-sudo; fi
STOOP_OVERLAY_TIERS="$fuse_tier" \
  run_command fuse-record "stoop: recorded " "$I" "$T/fuse-store" interchange \
  /bin/sh -c 'cat in >/dev/null'
if jq -e '.proofs[0].provenance.tracer == "overlay-fuse"' \
  "$T/fuse-store/proofs/interchange.json" >/dev/null; then
  echo "PASS fuse-proof-tracer overlay-fuse"
else
  echo "FAIL fuse-proof-tracer"
  fail=1
fi
STOOP_OVERLAY_TIERS=nfs-sudo \
  run_command nfs-reuses-fuse "stoop: skip interchange:" "$I" "$T/fuse-store" interchange \
  /bin/sh -c 'cat in >/dev/null'
grep -F 'stoop: skip interchange:' "$T/nfs-reuses-fuse.out" || true

STOOP_OVERLAY_TIERS=nfs-sudo \
  run_command nfs-record "stoop: recorded " "$I" "$T/nfs-store" interchange \
  /bin/sh -c 'cat in >/dev/null'
if jq -e '.proofs[0].provenance.tracer == "overlay-nfs"' \
  "$T/nfs-store/proofs/interchange.json" >/dev/null; then
  echo "PASS nfs-proof-tracer overlay-nfs"
else
  echo "FAIL nfs-proof-tracer"
  fail=1
fi
STOOP_OVERLAY_TIERS="$fuse_tier" \
  run_command fuse-reuses-nfs "stoop: skip interchange:" "$I" "$T/nfs-store" interchange \
  /bin/sh -c 'cat in >/dev/null'
grep -F 'stoop: skip interchange:' "$T/fuse-reuses-nfs.out" || true

# The empty checkout has no inputs for an executable outside the checkout.
run_command noop-record "stoop: recorded " "$NOOP" "$T/noop-store" noop /bin/true
if jq -e '.proofs[0].inputs == []' "$T/noop-store/proofs/noop.json" >/dev/null; then
  echo "PASS noop-zero-checkout-inputs"
else
  echo "FAIL noop-zero-checkout-inputs"
  [ ! -f "$T/noop-store/proofs/noop.json" ] || jq '.proofs[0].inputs' "$T/noop-store/proofs/noop.json"
  fail=1
fi

# A tool the command runs from a PATH directory outside the repository is not an input, so replacing
# it in place at the same path keeps the proof. This pins a documented limit, not a guarantee.
mkdir -p "$T/tool/bin"
printf '#!/bin/sh\nprintf "tool-version-one\\n"\n' > "$T/tool/bin/stoop-proof-helper"
chmod +x "$T/tool/bin/stoop-proof-helper"
tool='stoop-proof-helper; cat in > /dev/null; printf "tool-command-executed\n"'
PATH="$T/tool/bin:$PATH" run_command tool-record "stoop: recorded " \
  "$W" "$T/tool-store" tool /bin/sh -c "$tool"
check tool-record-ran-version-one "$T/tool-record.out" "tool-version-one"
PATH="$T/tool/bin:$PATH" run_command tool-skip "stoop: skip tool:" \
  "$W" "$T/tool-store" tool /bin/sh -c "$tool"
printf '#!/bin/sh\nprintf "tool-version-two-is-longer\\n"\n' > "$T/tool/bin/stoop-proof-helper"
PATH="$T/tool/bin:$PATH" run_command tool-replaced-in-place "stoop: skip tool:" \
  "$W" "$T/tool-store" tool /bin/sh -c "$tool"
# A skip replays what the recorded run printed, so the old output is there. Only a run of the
# command would print what the replaced tool says.
if grep -qF "tool-version-two-is-longer" "$T/tool-replaced-in-place.out"; then
  echo "FAIL a tool replaced in place ran the command"
  cat "$T/tool-replaced-in-place.out"
  fail=1
else
  echo "PASS a tool replaced in place kept the proof"
fi

# Inspect the recorded proof for the tracked input's Git blob ID.
R="$T/oid-repo"
mkdir -p "$R"
printf 'tracked input\n' > "$R/tracked.txt"
git_cmd=(env -i "PATH=$PATH" "HOME=$T/home" "XDG_CONFIG_HOME=$T/config" git -C "$R")
if "${git_cmd[@]}" init -q --object-format=sha1 \
  && "${git_cmd[@]}" config core.autocrlf false \
  && "${git_cmd[@]}" add -- tracked.txt \
  && "${git_cmd[@]}" -c user.name='Stoop Test' -c user.email=stoop@example.org \
       -c commit.gpgsign=false commit -qm fixture; then
  expected_oid="sha1:$("${git_cmd[@]}" rev-parse HEAD:tracked.txt)"
  sleep 2
  run_command oid-record "stoop: recorded " \
    "$R" "$T/oid-store" oid /bin/sh -c 'cat tracked.txt >/dev/null'
  check oid-epoch-captured "$T/oid-record.out" \
    "stoop: overlay OID evidence: captured=true changed=false"
  grep -F "stoop: overlay OID evidence:" "$T/oid-record.out" || true
  oid_proof="$T/oid-store/proofs/oid.json"
  if jq -e --arg oid "$expected_oid" \
    '[.proofs[0].inputs[] | select(.path == "tracked.txt")] as $inputs
     | ($inputs | length) == 1 and $inputs[0].oid == $oid' "$oid_proof" >/dev/null; then
    echo "PASS oid-matches-git-blob"
  else
    echo "FAIL oid-matches-git-blob (expected $expected_oid)"
    cat "$T/oid-record.out"
    [ ! -f "$oid_proof" ] || jq '.proofs[0].inputs' "$oid_proof"
    fail=1
  fi

  run_command oid-attributes-record "stoop: recorded " \
    "$R" "$T/oid-attributes-store" oid-attributes /bin/sh -c \
    'cat tracked.txt >/dev/null; printf "# changed\n" > .gitattributes'
  check oid-epoch-invalidated "$T/oid-attributes-record.out" \
    "stoop: overlay OID evidence: captured=true changed=true"
  grep -F "stoop: overlay OID evidence:" "$T/oid-attributes-record.out" || true
  attrs_proof="$T/oid-attributes-store/proofs/oid-attributes.json"
  if jq -e \
    '[.proofs[0].inputs[] | select(.path == "tracked.txt")] as $inputs
     | ($inputs | length) == 1 and ($inputs[0] | has("oid")) and $inputs[0].oid == null' \
    "$attrs_proof" >/dev/null; then
    echo "PASS oid-cleared-after-attributes-write"
  else
    echo "FAIL oid-cleared-after-attributes-write"
    cat "$T/oid-attributes-record.out"
    [ ! -f "$attrs_proof" ] || jq '.proofs[0].inputs' "$attrs_proof"
    fail=1
  fi
else
  echo "FAIL oid repository setup"
  fail=1
fi

# Both commands report the checkout mount from inside their own namespaces.
# Coordination stays outside the checkout, so it does not depend on cache
# visibility for changes made outside an observed run.
CROOT="$T/concurrent-root"
COORD="$T/concurrent-coord"
mkdir -p "$CROOT" "$COORD"
cat > "$T/concurrent.py" <<'PY'
import os
import sys
import time

root, mode, coord = sys.argv[1:]
mounts = []
with open("/proc/self/mountinfo", encoding="utf-8") as stream:
    for line in stream:
        before, after = line.rstrip().split(" - ", 1)
        fields = before.split()
        if fields[4] == root:
            mounts.append((fields[0], after.split()[0]))
if len(mounts) != 1:
    raise SystemExit(f"expected one checkout mount, got {mounts}")
mount_id, fs_type = mounts[0]
print(f"CONCURRENT_MOUNT id={mount_id} type={fs_type}", flush=True)
if mode == "hold":
    with open(os.path.join(coord, "ready"), "w", encoding="utf-8") as stream:
        stream.write(f"{mount_id} {fs_type}\n")
    deadline = time.monotonic() + 90
    while not os.path.exists(os.path.join(coord, "release")):
        if time.monotonic() >= deadline:
            raise SystemExit("concurrent run release timed out")
        time.sleep(0.05)
PY
(cd "$CROOT" && exec env -i PATH="$PATH" HOME="$T/home" XDG_CONFIG_HOME="$T/config" \
  GITHUB_OUTPUT="$GITHUB_OUTPUT" STOOP_STORE="$T/concurrent-first-store" \
  STOOP_DEBUG=1 STOOP_OVERLAY_TIERS="$TIER" \
  "$BIN" run --root "$CROOT" --observer overlay --key concurrent-first -- \
  /usr/bin/python3 -u "$T/concurrent.py" "$CROOT" hold "$COORD") > "$T/concurrent-first.out" 2>&1 &
first_pid=$!
for _ in $(seq 1 300); do
  [ -s "$COORD/ready" ] && break
  kill -0 "$first_pid" 2>/dev/null || break
  sleep 0.1
done
if [ ! -s "$COORD/ready" ]; then
  echo "FAIL concurrent-first did not reach its mounted command"
  cat "$T/concurrent-first.out"
  kill "$first_pid" 2>/dev/null || true
  wait "$first_pid" 2>/dev/null || true
  fail=1
else
  read -r first_mount first_type < "$COORD/ready"
  echo "first checkout mount id=$first_mount type=$first_type"
  if [ "$TIER" = fuse-host ]; then
    (cd "$CROOT" && env -i PATH="$PATH" HOME="$T/home" XDG_CONFIG_HOME="$T/config" \
      GITHUB_OUTPUT="$GITHUB_OUTPUT" STOOP_STORE="$T/concurrent-second-store" \
      STOOP_DEBUG=1 STOOP_OVERLAY_TIERS="$TIER" \
      "$BIN" run --root "$CROOT" --observer overlay --key concurrent-second -- \
      /usr/bin/python3 -u "$T/concurrent.py" "$CROOT" check "$COORD") \
      > "$T/concurrent-second.out" 2>&1
    second_rc=$?
    if [ "$second_rc" -ne 0 ]; then
      echo "FAIL concurrent-second exit $second_rc"
      cat "$T/concurrent-second.out"
      fail=1
    fi
    check concurrent-host-unavailable "$T/concurrent-second.out" "overlay tier=fuse-host unavailable:"
    check concurrent-host-unproved "$T/concurrent-second.out" "running without a proof"
    check concurrent-host-existing-mount "$T/concurrent-second.out" "CONCURRENT_MOUNT id=$first_mount type=$first_type"
    if [ -e "$T/concurrent-second-store/proofs/concurrent-second.json" ]; then
      echo "FAIL concurrent host fallback recorded a proof"
      fail=1
    else
      echo "PASS concurrent host fallback ran without a proof on the existing mount"
    fi
  else
    run_command concurrent-second "stoop: recorded " "$CROOT" "$T/concurrent-second-store" \
      concurrent-second /usr/bin/python3 -u "$T/concurrent.py" "$CROOT" check "$COORD"
    second_mount="$(sed -n 's/^CONCURRENT_MOUNT id=\([^ ]*\) type=.*/\1/p' "$T/concurrent-second.out")"
    if [ -n "$second_mount" ] && [ "$second_mount" != "$first_mount" ]; then
      echo "PASS concurrent private mounts are separate: first=$first_mount second=$second_mount"
    else
      echo "FAIL concurrent private mounts are not separate"
      cat "$T/concurrent-second.out"
      fail=1
    fi
  fi
  : > "$COORD/release"
  if ! wait "$first_pid"; then
    echo "FAIL concurrent-first exit"
    cat "$T/concurrent-first.out"
    fail=1
  fi
  check_tier concurrent-first "$T/concurrent-first.out"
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

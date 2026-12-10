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
printf 'all:\n\tcat in > out\n' > "$W/Makefile"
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

run_command() { # run_command <label> <expected> <root> <store> <key> <command>...
  local label="$1" expect="$2" root="$3" store="$4" key="$5"; shift 5
  local out="$T/$label.out"
  (cd "$root" && env -i PATH="$PATH" HOME="$T/home" XDG_CONFIG_HOME="$T/config" \
    GITHUB_OUTPUT="$GITHUB_OUTPUT" STOOP_STORE="$store" STOOP_DEBUG=1 \
    "$BIN" run --root "$root" --observer overlay --key "$key" -- "$@") > "$out" 2>&1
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

# A copy keeps the proof. Tool directories are not part of the view (the repository is the only
# observed root): a different PATH still runs the command, and the stated reason is the environment.
if cp -a "$W" "$T/moved"; then
  W="$T/moved"
  run copied-checkout "skip ci"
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
  if grep -qF "view changed" "$T/changed-path.out"; then
    echo "FAIL a tool directory changed the view"
    cat "$T/changed-path.out"
    fail=1
  else
    echo "PASS a tool directory did not change the view"
  fi
  run restored-path "skip ci"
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
if grep -qF "tool-command-executed" "$T/tool-replaced-in-place.out"; then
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

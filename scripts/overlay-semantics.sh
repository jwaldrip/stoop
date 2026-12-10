#!/usr/bin/env bash
# Exercise overlay reuse semantics in scratch Git worktrees.
# Usage: overlay-semantics.sh <stoop-binary>
set -uo pipefail

BIN="$1"
T="$(mktemp -d "${RUNNER_TEMP:-/tmp}/overlay-semantics.XXXXXX")"
trap 'rm -rf -- "$T"' EXIT
mkdir -p "$T/home" "$T/config"
fail=0

prepare() {
  local name="$1"
  W="$T/$name/work"
  STORE="$T/$name/store"
  mkdir -p "$W" "$STORE" || return 1
  git -C "$W" init -q || return 1
}

run_step() {
  local label="$1" expected="$2" command="$3" rc=0
  local out="$T/$label.stdout" err="$T/$label.stderr"
  local -a environment=("PATH=/usr/bin:/bin" "HOME=$T/home" "XDG_CONFIG_HOME=$T/config"
    "LC_ALL=C" "TZ=UTC" "SEMANTICS_USED=${SEMANTICS_USED:-first}"
    "SEMANTICS_UNUSED=${SEMANTICS_UNUSED:-first}" "STOOP_DEBUG=1")
  if [ "${STOOP_OVERLAY_TIERS+x}" ]; then
    environment+=("STOOP_OVERLAY_TIERS=$STOOP_OVERLAY_TIERS")
  fi
  (cd "$W" && env -i "${environment[@]}" "$BIN" run --root "$W" --store "$STORE" \
    --observer "${OBSERVER:-overlay}" --key semantics -- /bin/sh -c "$command") >"$out" 2>"$err" || rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "$label exited $rc"
    cat "$out" "$err"
    return 1
  fi
  if [ "$expected" = recorded ]; then
    if ! grep -qE '^stoop: recorded [0-9]+ inputs for semantics$' "$err" ||
       ! grep -qxF COMMAND_EXECUTED "$out"; then
      echo "$label did not execute and record"
      cat "$out" "$err"
      return 1
    fi
  elif [ "$expected" = skip ]; then
    if ! grep -qF 'stoop: skip semantics:' "$err" || grep -qxF COMMAND_EXECUTED "$out"; then
      echo "$label did not skip"
      cat "$out" "$err"
      return 1
    fi
  elif { grep -qF 'stoop: skip semantics:' "$err" && ! grep -qxF COMMAND_EXECUTED "$out"; } ||
       { grep -qE '^stoop: recorded [0-9]+ inputs for semantics$' "$err" && grep -qxF COMMAND_EXECUTED "$out"; }; then
    :
  else
    echo "$label neither skipped nor executed with a recorded proof"
    cat "$out" "$err"
    return 1
  fi
}

case_s1() {
  prepare s1 || return 1
  local cmd='if [ -e a/b/c ]; then echo LOOKUP=present; else echo LOOKUP=absent; fi; echo COMMAND_EXECUTED'
  run_step s1-first recorded "$cmd" || return 1
  grep -qxF LOOKUP=absent "$T/s1-first.stdout" || return 1
  run_step s1-unchanged skip "$cmd" || return 1
  mkdir -p "$W/z/b" && printf 'other\n' >"$W/z/b/c" || return 1
  run_step s1-other-ancestor skip "$cmd" || return 1
  mkdir -p "$W/a/b" && printf 'found\n' >"$W/a/b/c" || return 1
  run_step s1-created recorded "$cmd" || return 1
  grep -qxF LOOKUP=present "$T/s1-created.stdout" || return 1
}

case_s2() {
  prepare s2 || return 1
  printf 'initial\n' >"$W/data" || return 1
  local cmd='value=$(cat data); printf "%s\n" "$value" > data; echo COMMAND_EXECUTED'
  run_step s2-first recorded "$cmd" || return 1
  run_step s2-same-bytes skip "$cmd" || return 1
  printf 'different content\n' >"$W/data" || return 1
  run_step s2-edited recorded "$cmd" || return 1
  [ "$(cat "$W/data")" = 'different content' ] || return 1
}

case_s3() {
  prepare s3 || return 1
  printf '0\n' >"$W/counter" || return 1
  local cmd='n=$(cat counter); printf "%s\n" "$((n + 1))" > counter; echo COMMAND_EXECUTED'
  local n
  for n in 1 2 3; do
    run_step "s3-$n" recorded "$cmd" || return 1
    if [ "$(cat "$W/counter")" != "$n" ]; then
      echo "counter did not reach $n"
      return 1
    fi
  done
}

s4_trial() {
  local OBSERVER="$1" label="s4-$1" entry
  prepare "$label" || return 1
  printf 'unchanged bytes\n' >"$W/target" || return 1
  printf '.PHONY: all\nall:\n\t@ls -l target\n\t@echo COMMAND_EXECUTED\n' >"$W/Makefile" || return 1
  touch -t 202001010000 "$W/target" || return 1
  local cmd='make -f Makefile all'
  run_step "$label-first" recorded "$cmd" || return 1
  grep -qF 2020 "$T/$label-first.stdout" || return 1
  entry=$(jq -er '[.proofs[0].inputs[] | select(.path == "target") | "key=\(.path) id=\(.id)"]
    | if length == 1 then .[0] else error("expected one target input") end' \
    "$STORE/proofs/semantics.json") || return 1
  echo "S4 $OBSERVER input: $entry"
  run_step "$label-unchanged" skip "$cmd" || return 1
  touch -t 202101010000 "$W/target" || return 1
  run_step "$label-mtime" observe "$cmd" || return 1
  if grep -qF 'stoop: skip semantics:' "$T/$label-mtime.stderr"; then
    echo "S4 $OBSERVER after mtime change: skipped"
    if [ "$OBSERVER" = overlay ]; then S4_OVERLAY=skipped; else S4_PTRACE=skipped; fi
  else
    grep -qF 2021 "$T/$label-mtime.stdout" || return 1
    echo "S4 $OBSERVER after mtime change: reran"
    if [ "$OBSERVER" = overlay ]; then S4_OVERLAY=reran; else S4_PTRACE=reran; fi
  fi
}

case_s4() {
  local S4_OVERLAY=unknown S4_PTRACE=unknown failed=0
  s4_trial overlay || failed=1
  s4_trial ptrace || failed=1
  [ "$failed" -eq 0 ] || return 1
  if [ "$S4_OVERLAY" = skipped ]; then
    if [ "$S4_PTRACE" = skipped ]; then
      echo 'S4 mtime behavior is under review: both observers skipped'
    else
      echo 'S4 overlay skipped while ptrace reran'
    fi
    return 1
  fi
}

case_s5() {
  prepare s5 || return 1
  mkdir -p "$W/files" && printf 'first\n' >"$W/files/alpha" || return 1
  local cmd='ls -1 files; echo COMMAND_EXECUTED'
  run_step s5-first recorded "$cmd" || return 1
  grep -qxF alpha "$T/s5-first.stdout" || return 1
  run_step s5-unchanged skip "$cmd" || return 1
  printf 'different unread content\n' >"$W/files/alpha" || return 1
  run_step s5-content skip "$cmd" || return 1
  printf 'new\n' >"$W/files/beta" || return 1
  run_step s5-added recorded "$cmd" || return 1
  grep -qxF beta "$T/s5-added.stdout" || return 1
}

case_s7() {
  prepare s7 || return 1
  local cmd='printf "VALUE=%s\n" "$SEMANTICS_USED"; echo COMMAND_EXECUTED'
  SEMANTICS_USED=first SEMANTICS_UNUSED=first run_step s7-first recorded "$cmd" || return 1
  grep -qxF VALUE=first "$T/s7-first.stdout" || return 1
  SEMANTICS_USED=first SEMANTICS_UNUSED=first run_step s7-unchanged skip "$cmd" || return 1
  SEMANTICS_USED=first SEMANTICS_UNUSED=second run_step s7-unused skip "$cmd" || return 1
  SEMANTICS_USED=second SEMANTICS_UNUSED=second run_step s7-used recorded "$cmd" || return 1
  grep -qxF VALUE=second "$T/s7-used.stdout" || return 1
}

for case_name in s1 s2 s3 s4 s5 s7; do
  log="$T/$case_name.log"
  if "case_$case_name" >"$log" 2>&1; then
    echo "PASS S${case_name#s}"
    if [ "$case_name" = s4 ]; then cat "$log"; fi
  else
    echo "FAIL S${case_name#s}"
    cat "$log"
    fail=1
  fi
done

echo "overall: $([ "$fail" -eq 0 ] && echo PASS || echo FAIL)"
exit "$fail"

#!/usr/bin/env bash
# Exercise overlay reuse semantics in scratch Git worktrees.
# Usage: overlay-semantics.sh <stoop-binary> [--expect-fault]
set -uo pipefail

BIN=
expect_fault=0
for arg in "$@"; do
  case "$arg" in
    --expect-fault) expect_fault=1 ;;
    -*) echo "unknown option: $arg" >&2; exit 2 ;;
    *) if [ -n "$BIN" ]; then echo 'expected one stoop binary' >&2; exit 2; fi; BIN="$arg" ;;
  esac
done
if [ -z "$BIN" ]; then echo 'expected a stoop binary' >&2; exit 2; fi
if [ "$expect_fault" -eq 1 ]; then
  export STOOP_TEST_NO_BOUND_PRIORS=1 STOOP_TEST_NO_FILE_COMMAND_CHECK=1
fi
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
  if [ "${STOOP_TEST_NO_BOUND_PRIORS+x}" ]; then
    environment+=("STOOP_TEST_NO_BOUND_PRIORS=$STOOP_TEST_NO_BOUND_PRIORS")
  fi
  if [ "${STOOP_TEST_NO_FILE_COMMAND_CHECK+x}" ]; then
    environment+=("STOOP_TEST_NO_FILE_COMMAND_CHECK=$STOOP_TEST_NO_FILE_COMMAND_CHECK")
  fi
  if [ "${CASE_GITHUB_OUTPUT+x}" ]; then
    environment+=("GITHUB_OUTPUT=$CASE_GITHUB_OUTPUT")
  fi
  if [ "${CASE_UNRELATED+x}" ]; then
    environment+=("SEMANTICS_UNRELATED=$CASE_UNRELATED")
  fi
  (cd "$W" && exec env -i "${environment[@]}" "$BIN" run --root "$W" --store "$STORE" \
    --observer overlay --key semantics -- /bin/sh -c "$command") >"$out" 2>"$err" || rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "$label exited $rc"
    cat "$out" "$err"
    return 1
  fi
  if [ "$expected" = observe ]; then return 0; fi
  if [ "$expected" = recorded ]; then
    if ! grep -qE '^stoop: recorded [0-9]+ inputs for semantics$' "$err" ||
       ! grep -qxF COMMAND_EXECUTED "$out"; then
      echo "$label did not execute and record"
      cat "$out" "$err"
      return 1
    fi
  else
    if ! grep -qF 'stoop: skip semantics:' "$err" || grep -qxF COMMAND_EXECUTED "$out"; then
      echo "$label did not skip"
      cat "$out" "$err"
      return 1
    fi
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
    if ! run_step "s3-$n" recorded "$cmd"; then
      if [ "$n" -gt 1 ] && grep -qF 'stoop: skip semantics:' "$T/s3-$n.stderr" &&
         [ "$(cat "$W/counter")" = "$((n - 1))" ]; then
        echo 'S3 fault witness: a reused proof skipped the increment'
        return 3
      fi
      return 1
    fi
    if [ "$(cat "$W/counter")" != "$n" ]; then
      echo "counter did not reach $n"
      return 1
    fi
  done
}

case_s4() {
  prepare s4 || return 1
  printf 'unchanged bytes\n' >"$W/target" || return 1
  mkdir -p "$W/other" && printf 'unread\n' >"$W/other/file" || return 1
  printf '.PHONY: all\nall:\n\t@ls -l target || [ ! -e target ]\n\t@echo COMMAND_EXECUTED\n' >"$W/Makefile" || return 1
  touch -t 202001010000 "$W/target" || return 1
  local cmd='make -f Makefile all' size
  size=$(wc -c <"$W/target") || return 1
  run_step s4-first recorded "$cmd" || return 1
  grep -qF 2020 "$T/s4-first.stdout" || return 1
  run_step s4-unchanged skip "$cmd" || return 1
  printf 'different unread content\n' >"$W/other/file" || return 1
  run_step s4-unread skip "$cmd" || return 1
  touch -t 202101010000 "$W/target" || return 1
  run_step s4-mtime skip "$cmd" || return 1
  printf 'different bytes\n' >"$W/target" || return 1
  if [ "$(wc -c <"$W/target")" -ne "$size" ]; then
    echo 'S4 content control changed the file size'
    return 1
  fi
  run_step s4-content recorded "$cmd" || return 1
  rm "$W/target" || return 1
  run_step s4-deleted recorded "$cmd" || return 1
}

case_s5() {
  prepare s5 || return 1
  mkdir -p "$W/files" && printf 'first\n' >"$W/files/alpha" || return 1
  git -C "$W" add -- files/alpha || return 1
  local cmd='perl -e '\''opendir(my $d, "files") or die $!; for (sort readdir($d)) { next if $_ eq "." or $_ eq ".."; print "$_\n"; } print "COMMAND_EXECUTED\n";'\'''
  run_step s5-first recorded "$cmd" || return 1
  grep -qxF alpha "$T/s5-first.stdout" || return 1
  run_step s5-unchanged skip "$cmd" || return 1
  printf 'different unread content\n' >"$W/files/alpha" || return 1
  run_step s5-content skip "$cmd" || return 1
  printf 'new\n' >"$W/files/beta" || return 1
  git -C "$W" add -- files/beta || return 1
  run_step s5-added recorded "$cmd" || return 1
  grep -qxF beta "$T/s5-added.stdout" || return 1
}

case_s6() {
  prepare s6 || return 1
  local CASE_GITHUB_OUTPUT="$T/s6/github-output" CASE_UNRELATED="$T/s6/unrelated"
  local cmd='printf "v=seen\n" >> "$GITHUB_OUTPUT"; echo COMMAND_EXECUTED'
  local control='printf x >> "$SEMANTICS_UNRELATED"; echo COMMAND_EXECUTED'
  local result=0
  : >"$CASE_GITHUB_OUTPUT" || return 1
  run_step s6-first observe "$cmd" || return 1
  if [ "$(cat "$CASE_GITHUB_OUTPUT")" != 'v=seen' ] ||
     ! grep -qxF COMMAND_EXECUTED "$T/s6-first.stdout"; then
    echo 'S6 first output was missing'
    cat "$T/s6-first.stderr"
    return 1
  fi
  : >"$CASE_GITHUB_OUTPUT" || return 1
  run_step s6-second observe "$cmd" || return 1
  if [ "$(cat "$CASE_GITHUB_OUTPUT")" != 'v=seen' ] ||
     ! grep -qxF COMMAND_EXECUTED "$T/s6-second.stdout"; then
    if grep -qE '^stoop: recorded [0-9]+ inputs for semantics$' "$T/s6-first.stderr" &&
       grep -qF 'stoop: skip semantics:' "$T/s6-second.stderr" &&
       [ ! -s "$CASE_GITHUB_OUTPUT" ]; then
      echo 'S6 fault witness: the first run recorded and the second skipped without an output'
      result=3
    else
      echo 'S6 second output was missing'
      result=1
    fi
    cat "$T/s6-first.stderr" "$T/s6-second.stderr"
  elif ! grep -qF 'stoop: not recorded: it wrote a GitHub Actions file command' "$T/s6-first.stderr" ||
       ! grep -qF 'stoop: not recorded: it wrote a GitHub Actions file command' "$T/s6-second.stderr"; then
    echo 'S6 file-command writes were not refused as expected'
    cat "$T/s6-first.stderr" "$T/s6-second.stderr"
    result=1
  fi

  run_step s6-control-first recorded "$control" || return 1
  run_step s6-control-second skip "$control" || return 1
  if [ "$(cat "$CASE_UNRELATED")" != x ]; then
    echo 'S6 unrelated output did not run exactly once'
    return 1
  fi
  echo 'S6 unrelated output: recorded then skipped'
  return "$result"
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

for case_name in s1 s2 s3 s4 s5 s6 s7; do
  log="$T/$case_name.log"
  status=0
  "case_$case_name" >"$log" 2>&1 || status=$?
  if [ "$status" -eq 0 ]; then
    echo "PASS S${case_name#s}"
    if [ "$case_name" = s6 ]; then cat "$log"; fi
  else
    echo "FAIL S${case_name#s}"
    cat "$log"
  fi
  if [ "$expect_fault" -eq 1 ] && { [ "$case_name" = s3 ] || [ "$case_name" = s6 ]; }; then
    if [ "$status" -ne 3 ]; then
      echo "S${case_name#s} did not expose the expected fault"
      fail=1
    fi
  elif [ "$status" -ne 0 ]; then
    fail=1
  fi
done

echo "overall: $([ "$fail" -eq 0 ] && echo PASS || echo FAIL)"
exit "$fail"

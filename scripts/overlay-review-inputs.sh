#!/usr/bin/env bash
# Exercise what the overlay records as inputs, for the S3 review findings, on one Linux tier.
# Usage: overlay-review-inputs.sh <stoop-binary> <tier>
# Each case prints PASS <case> or FAIL <case> <why>. The exit status is nonzero if any case fails.
# A defect case expects its second run to execute, because the first run's recorded inputs no longer
# describe the tree. Its control has the same setup with no change and expects its second run to skip.
set -u
umask 022

BIN="$1"
TIER="${2:?usage: overlay-review-inputs.sh <stoop-binary> <tier>}"
T="$(mktemp -d "${RUNNER_TEMP:-/tmp}/overlay-review-inputs.XXXXXX")"
ORIGINAL_PATH="$PATH"
fail=0
case_why=''

# The EXIT trap invokes this function.
# shellcheck disable=SC2329
cleanup() {
  rm -rf -- "$T"
}
trap cleanup EXIT

# Record the first reason the current case failed. end_case prints it.
bad() {
  fail=1
  if [ -z "$case_why" ]; then case_why="$1"; fi
  if [ "${2:-}" ] && [ -f "$2" ]; then
    echo "--- $2"
    cat "$2"
  fi
}

end_case() {
  if [ -z "$case_why" ]; then
    echo "PASS $1"
  else
    echo "FAIL $1 $case_why"
  fi
  case_why=''
}

# new_case <name>: a fresh checkout, proof store and home directory.
new_case() {
  mkdir -p "$T/$1/work" "$T/$1/store" "$T/$1/home"
}

# reset_env <name>: the environment a case starts from. A case adds only what it tests.
reset_env() {
  export HOME="$T/$1/home"
  export PATH="$ORIGINAL_PATH"
  unset RUNNER_TOOL_CACHE GITHUB_EVENT_PATH REVIEW_SENTINEL
}

# run_once <name> <iteration> <command>: one stoop run of the command in the case's checkout.
run_once() {
  local name="$1" iteration="$2" command="$3"
  local base="$T/$name" output="$T/$name/$iteration"
  (cd "$base/work" && env -u STOOP_OFF -u STOOP_FULL \
    STOOP_DEBUG=1 STOOP_OVERLAY_TIERS="$TIER" \
    "$BIN" run --root "$base/work" --store "$base/store" --observer overlay \
    --key review -- /bin/sh -c "$command") >"$output.stdout" 2>"$output.stderr"
  local rc=$?
  if [ "$rc" -ne 0 ]; then bad "run $iteration exited $rc" "$output.stderr"; fi
}

# recorded <name> <iteration>: the run started on the tier under test and recorded its proof.
recorded() {
  local log="$T/$1/$2.stderr"
  if ! grep -Eq "^stoop: overlay frontend=[a-z]+ tier=${TIER}\$" "$log"; then
    bad "run $2 did not start on tier $TIER" "$log"
  elif ! grep -Eq '^stoop: recorded ' "$log"; then
    bad "run $2 was not recorded" "$log"
  fi
}

# executed <name> <iteration>: the run did not skip, so the command ran and was recorded.
executed() {
  local log="$T/$1/$2.stderr"
  if grep -Eq '^stoop: skip ' "$log"; then
    bad "run $2 skipped although its inputs changed" "$log"
  else
    recorded "$1" "$2"
  fi
}

# skipped <name> <iteration> [why]: the run skipped because nothing it depends on changed.
skipped() {
  local log="$T/$1/$2.stderr"
  if ! grep -Eq '^stoop: skip ' "$log"; then
    bad "run $2 did not skip${3:+: $3}" "$log"
  fi
}

# expect_file <name> <path-in-work> <text>: the file holds this text, ignoring a final newline.
expect_file() {
  local got
  got="$(cat "$T/$1/work/$2" 2>/dev/null)"
  if [ "$got" != "$3" ]; then bad "$2 is '$got', expected '$3'"; fi
}

# proof_paths <name>: the input paths of the proof the first run recorded, sorted, one per line.
proof_paths() {
  jq -r '.proofs[0].inputs[].path' "$T/$1/store/proofs/review.json" 2>/dev/null | sort
}

# expect_inputs <name> <expected>: the recorded input paths are exactly these, one per line.
expect_inputs() {
  local got
  got="$(proof_paths "$1")"
  if [ "$got" != "$2" ]; then
    bad "recorded inputs are '$(echo "$got" | tr '\n' ' ')', expected '$(echo "$2" | tr '\n' ' ')'"
  fi
}

# F2 defect: a descriptor opened before the file is replaced still reads the old bytes.
case_f2_replaced_then_read_old_descriptor() {
  local n=f2-replaced-then-read-old-descriptor
  new_case "$n"
  reset_env "$n"
  printf 'old\n' > "$T/$n/work/config"
  local cmd='exec 3< config; printf "new\n" > tmp; mv tmp config; cat <&3 > result'
  run_once "$n" 1 "$cmd"
  recorded "$n" 1
  expect_file "$n" result old
  run_once "$n" 2 "$cmd"
  executed "$n" 2
  expect_file "$n" result new
  end_case "$n"
}

# F2 control: the same open descriptor, with no replacement.
case_f2_control_open_read() {
  local n=f2-control-open-read
  new_case "$n"
  reset_env "$n"
  printf 'old\n' > "$T/$n/work/config"
  local cmd='exec 3< config; cat <&3 > result'
  run_once "$n" 1 "$cmd"
  recorded "$n" 1
  expect_file "$n" result old
  run_once "$n" 2 "$cmd"
  skipped "$n" 2
  end_case "$n"
}

# F3 defect: a zero-length file is read and then appended to. Reading it gives no content request.
case_f3_empty_read_then_append() {
  local n=f3-empty-read-then-append
  new_case "$n"
  reset_env "$n"
  : > "$T/$n/work/counter"
  local cmd='cat counter > seen; printf X >> counter'
  run_once "$n" 1 "$cmd"
  recorded "$n" 1
  expect_file "$n" counter X
  run_once "$n" 2 "$cmd"
  executed "$n" 2
  expect_file "$n" counter XX
  end_case "$n"
}

# F3 control: the same zero-length file, read and not written.
case_f3_control_read_only() {
  local n=f3-control-read-only
  new_case "$n"
  reset_env "$n"
  : > "$T/$n/work/counter"
  local cmd='wc -c < counter > count'
  run_once "$n" 1 "$cmd"
  recorded "$n" 1
  run_once "$n" 2 "$cmd"
  skipped "$n" 2
  end_case "$n"
}

# F4 defect: a file in an additional observed root (the cargo home) is read, then rewritten.
case_f4_additional_root_rewrite() {
  local n=f4-additional-root-rewrite
  new_case "$n"
  reset_env "$n"
  mkdir -p "$T/$n/home/.cargo/bin"
  printf 'foo\n' > "$T/$n/home/.cargo/config.toml"
  export PATH="$T/$n/home/.cargo/bin:$ORIGINAL_PATH"
  local cmd='if grep -q foo "$HOME/.cargo/config.toml"; then echo yes > result; else echo no > result; fi; printf x > "$HOME/.cargo/config.toml"'
  run_once "$n" 1 "$cmd"
  recorded "$n" 1
  expect_file "$n" result yes
  run_once "$n" 2 "$cmd"
  executed "$n" 2
  expect_file "$n" result no
  end_case "$n"
}

# F4 control: the same additional root, read and not rewritten.
case_f4_control_read_only() {
  local n=f4-control-read-only
  new_case "$n"
  reset_env "$n"
  mkdir -p "$T/$n/home/.cargo/bin"
  printf 'foo\n' > "$T/$n/home/.cargo/config.toml"
  export PATH="$T/$n/home/.cargo/bin:$ORIGINAL_PATH"
  local cmd='if grep -q foo "$HOME/.cargo/config.toml"; then echo yes > result; else echo no > result; fi'
  run_once "$n" 1 "$cmd"
  recorded "$n" 1
  expect_file "$n" result yes
  run_once "$n" 2 "$cmd"
  skipped "$n" 2
  end_case "$n"
}

# E7 defect: an absent file under a mounted tool root (on PATH) falls back to a checkout file.
case_e7_tool_root_absence() {
  local n=e7-tool-root-absence
  new_case "$n"
  reset_env "$n"
  printf 'D\n' > "$T/$n/work/default"
  mkdir -p "$T/$n/cache/bin"
  export RUNNER_TOOL_CACHE="$T/$n/cache"
  export PATH="$RUNNER_TOOL_CACHE/bin:$ORIGINAL_PATH"
  local cmd='if [ -f "$RUNNER_TOOL_CACHE/bin/config" ]; then cat "$RUNNER_TOOL_CACHE/bin/config" > result; else cat default > result; fi'
  run_once "$n" 1 "$cmd"
  recorded "$n" 1
  expect_file "$n" result D
  rm -rf "$T/$n/cache"
  mkdir -p "$T/$n/cache/bin"
  printf 'C\n' > "$T/$n/cache/bin/config"
  run_once "$n" 2 "$cmd"
  executed "$n" 2
  expect_file "$n" result C
  end_case "$n"
}

# E7 control: the same tool root, with the file absent both times.
case_e7_control_absent_both() {
  local n=e7-control-absent-both
  new_case "$n"
  reset_env "$n"
  printf 'D\n' > "$T/$n/work/default"
  mkdir -p "$T/$n/cache/bin"
  export RUNNER_TOOL_CACHE="$T/$n/cache"
  export PATH="$RUNNER_TOOL_CACHE/bin:$ORIGINAL_PATH"
  local cmd='if [ -f "$RUNNER_TOOL_CACHE/bin/config" ]; then cat "$RUNNER_TOOL_CACHE/bin/config" > result; else cat default > result; fi'
  run_once "$n" 1 "$cmd"
  recorded "$n" 1
  expect_file "$n" result D
  rm -rf "$T/$n/cache"
  mkdir -p "$T/$n/cache/bin"
  run_once "$n" 2 "$cmd"
  skipped "$n" 2
  end_case "$n"
}

# E1 defect: the command chooses a checkout file from the Actions event payload.
case_e1_event_payload_read() {
  local n=e1-event-payload-read
  new_case "$n"
  reset_env "$n"
  mkdir -p "$T/$n/runner"
  printf '{"sel":"a"}\n' > "$T/$n/runner/event.json"
  printf 'A\n' > "$T/$n/work/a"
  printf 'B\n' > "$T/$n/work/b"
  export GITHUB_EVENT_PATH="$T/$n/runner/event.json"
  local cmd='sel=$(grep -o "[ab]" "$GITHUB_EVENT_PATH"); cat "$sel" > result'
  run_once "$n" 1 "$cmd"
  recorded "$n" 1
  expect_file "$n" result A
  printf '{"sel":"b"}\n' > "$T/$n/runner/event.json"
  run_once "$n" 2 "$cmd"
  executed "$n" 2
  expect_file "$n" result B
  end_case "$n"
}

# E1 control: the same payload, unchanged.
case_e1_control_unchanged_payload() {
  local n=e1-control-unchanged-payload
  new_case "$n"
  reset_env "$n"
  mkdir -p "$T/$n/runner"
  printf '{"sel":"a"}\n' > "$T/$n/runner/event.json"
  printf 'A\n' > "$T/$n/work/a"
  printf 'B\n' > "$T/$n/work/b"
  export GITHUB_EVENT_PATH="$T/$n/runner/event.json"
  local cmd='sel=$(grep -o "[ab]" "$GITHUB_EVENT_PATH"); cat "$sel" > result'
  run_once "$n" 1 "$cmd"
  recorded "$n" 1
  expect_file "$n" result A
  run_once "$n" 2 "$cmd"
  skipped "$n" 2
  end_case "$n"
}

# E5 defect: an environment dump run from a checkout directory that is not on PATH, with an ordinary
# variable changed between runs.
case_e5_indirect_env_dump() {
  local n=e5-indirect-env-dump
  new_case "$n"
  reset_env "$n"
  mkdir -p "$T/$n/work/tools"
  cp "$(command -v printenv)" "$T/$n/work/tools/printenv"
  local cmd='p=./tools/print; "$p"env > result'
  export REVIEW_SENTINEL=one
  run_once "$n" 1 "$cmd"
  recorded "$n" 1
  grep -q 'REVIEW_SENTINEL=one' "$T/$n/work/result" || bad "run 1 did not dump the environment" "$T/$n/work/result"
  export REVIEW_SENTINEL=two
  run_once "$n" 2 "$cmd"
  executed "$n" 2
  grep -q 'REVIEW_SENTINEL=two' "$T/$n/work/result" || bad "run 2 did not dump the changed environment" "$T/$n/work/result"
  end_case "$n"
}

# E5 control: the same program, only looked up and never run.
case_e5_control_stat_only() {
  local n=e5-control-stat-only
  new_case "$n"
  reset_env "$n"
  mkdir -p "$T/$n/work/tools"
  cp "$(command -v printenv)" "$T/$n/work/tools/printenv"
  local cmd='if [ -e ./tools/printenv ]; then echo present > result; else echo absent > result; fi'
  export REVIEW_SENTINEL=one
  run_once "$n" 1 "$cmd"
  recorded "$n" 1
  expect_file "$n" result present
  export REVIEW_SENTINEL=two
  run_once "$n" 2 "$cmd"
  skipped "$n" 2
  end_case "$n"
}

# E5 control: an environment dump found on PATH, which is counted today.
case_e5_control_path_dump() {
  local n=e5-control-path-dump
  new_case "$n"
  reset_env "$n"
  local cmd='env > result'
  export REVIEW_SENTINEL=one
  run_once "$n" 1 "$cmd"
  recorded "$n" 1
  grep -q 'REVIEW_SENTINEL=one' "$T/$n/work/result" || bad "run 1 did not dump the environment" "$T/$n/work/result"
  export REVIEW_SENTINEL=two
  run_once "$n" 2 "$cmd"
  executed "$n" 2
  grep -q 'REVIEW_SENTINEL=two' "$T/$n/work/result" || bad "run 2 did not dump the changed environment" "$T/$n/work/result"
  end_case "$n"
}

# A checkout with a file and a symbolic link to it.
symlink_case() {
  new_case "$1"
  reset_env "$1"
  printf 'target\n' > "$T/$1/work/target"
  ln -s target "$T/$1/work/link"
}

# Item 8 defect: a command that only reads a link must record the link, not its target.
case_item8_readlink_records_only_the_link() {
  local n=item8-readlink-only
  symlink_case "$n"
  run_once "$n" 1 'readlink link > result'
  recorded "$n" 1
  expect_inputs "$n" 'link'
  end_case "$n"
}

# Item 8 control: a command that follows the link reads the target as well.
case_item8_following_a_link_records_its_target() {
  local n=item8-follow-link
  symlink_case "$n"
  run_once "$n" 1 'cat link > result'
  recorded "$n" 1
  expect_inputs "$n" "$(printf 'link\ntarget')"
  end_case "$n"
}

# Item 8 control: a command that reads nothing records no checkout input.
case_item8_no_op_records_no_checkout_input() {
  local n=item8-no-op
  symlink_case "$n"
  run_once "$n" 1 'true'
  recorded "$n" 1
  local got
  got="$(proof_paths "$n" | grep -v '^/')"
  if [ -n "$got" ]; then bad "a no-op run recorded checkout inputs: $(echo "$got" | tr '\n' ' ')"; fi
  end_case "$n"
}

# A git checkout whose directory sub holds a tracked file a, and nothing else.
git_checkout() {
  git -C "$T/$1/work" init -q
  mkdir -p "$T/$1/work/sub"
  printf 'a\n' > "$T/$1/work/sub/a"
  git -C "$T/$1/work" add -- sub/a
}

# Owner item 1 defect: an untracked file added to a listed directory must not rerun the step.
case_item1_untracked_add_skips() {
  local n=item1-untracked-add-skips
  new_case "$n"
  reset_env "$n"
  git_checkout "$n"
  local cmd='ls -f sub > result'
  run_once "$n" 1 "$cmd"
  recorded "$n" 1
  printf 'x\n' > "$T/$n/work/sub/extra"
  run_once "$n" 2 "$cmd"
  skipped "$n" 2 "an untracked file in a listed directory reran the step"
  end_case "$n"
}

# Owner item 1 control: the same tracked listing, unchanged, still skips.
case_item1_unchanged_skips() {
  local n=item1-unchanged-skips
  new_case "$n"
  reset_env "$n"
  git_checkout "$n"
  local cmd='ls -f sub > result'
  run_once "$n" 1 "$cmd"
  recorded "$n" 1
  run_once "$n" 2 "$cmd"
  skipped "$n" 2
  end_case "$n"
}

# Owner item 1 defect: git add of a name makes the next run execute, after an untracked add skipped.
case_item1_git_add_executes() {
  local n=item1-git-add-executes
  new_case "$n"
  reset_env "$n"
  git_checkout "$n"
  local cmd='ls -f sub > result'
  run_once "$n" 1 "$cmd"
  recorded "$n" 1
  printf 'x\n' > "$T/$n/work/sub/extra"
  run_once "$n" 2 "$cmd"
  skipped "$n" 2 "an untracked file in a listed directory reran the step"
  git -C "$T/$n/work" add -- sub/extra
  run_once "$n" 3 "$cmd"
  executed "$n" 3
  end_case "$n"
}

# Owner item 1 control: removing a tracked name reruns the step.
case_item1_remove_tracked_executes() {
  local n=item1-remove-tracked-executes
  new_case "$n"
  reset_env "$n"
  git_checkout "$n"
  printf 'b\n' > "$T/$n/work/sub/b"
  git -C "$T/$n/work" add -- sub/b
  local cmd='ls -f sub > result'
  run_once "$n" 1 "$cmd"
  recorded "$n" 1
  git -C "$T/$n/work" rm -q -- sub/b
  run_once "$n" 2 "$cmd"
  executed "$n" 2
  end_case "$n"
}

# Owner item 1 control: outside a repository every name counts, as today, so an added file reruns.
case_item1_plain_directory_counts_every_name() {
  local n=item1-plain-directory-counts-every-name
  new_case "$n"
  reset_env "$n"
  mkdir -p "$T/$n/work/sub"
  printf 'a\n' > "$T/$n/work/sub/a"
  local cmd='ls -f sub > result'
  run_once "$n" 1 "$cmd"
  recorded "$n" 1
  printf 'x\n' > "$T/$n/work/sub/extra"
  run_once "$n" 2 "$cmd"
  executed "$n" 2
  end_case "$n"
}

# Owner item 1 control: outside a repository, an unchanged listing still skips.
case_item1_plain_directory_unchanged_skips() {
  local n=item1-plain-directory-unchanged-skips
  new_case "$n"
  reset_env "$n"
  mkdir -p "$T/$n/work/sub"
  printf 'a\n' > "$T/$n/work/sub/a"
  local cmd='ls -f sub > result'
  run_once "$n" 1 "$cmd"
  recorded "$n" 1
  run_once "$n" 2 "$cmd"
  skipped "$n" 2
  end_case "$n"
}

case_f2_replaced_then_read_old_descriptor
case_f2_control_open_read
case_f3_empty_read_then_append
case_f3_control_read_only
case_f4_additional_root_rewrite
case_f4_control_read_only
case_e7_tool_root_absence
case_e7_control_absent_both
case_e1_event_payload_read
case_e1_control_unchanged_payload
case_e5_indirect_env_dump
case_e5_control_stat_only
case_e5_control_path_dump
case_item8_readlink_records_only_the_link
case_item8_following_a_link_records_its_target
case_item8_no_op_records_no_checkout_input
case_item1_untracked_add_skips
case_item1_unchanged_skips
case_item1_git_add_executes
case_item1_remove_tracked_executes
case_item1_plain_directory_counts_every_name
case_item1_plain_directory_unchanged_skips

echo "overall: $([ "$fail" -eq 0 ] && echo PASS || echo FAIL) tier=$TIER"
exit "$fail"

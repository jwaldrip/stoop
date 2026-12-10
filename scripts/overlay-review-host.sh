#!/usr/bin/env bash
# Review cases for overlay findings F6, F7, F12, F13, F14 and F15.
#
# Usage: overlay-review-host.sh <stoop-binary> <tier>
#   <tier> is fuse-sudo or nfs-sudo and is forced with STOOP_OVERLAY_TIERS in every case.
#   f6-switch records on nfs-sudo, then reuses that proof on fuse-sudo, so it runs only
#   in the nfs-sudo pass.
#
# Each case compares what the command wrote under the overlay with what the same command
# wrote natively in the same directory. Each case also has a control whose inputs do not
# change, and the control must still skip. Prints PASS <case> or FAIL <case> <why>, and
# exits nonzero when any case fails.
set -u
umask 022

BIN="$1"
TIER="$2"
T="$(mktemp -d "${RUNNER_TEMP:-/tmp}/overlay-review-host.XXXXXX")"
OLD_PATH="$PATH"
TC=
fail=0
case_name=
case_why=
W=

cleanup() {
  if [ -n "$TC" ]; then rm -rf -- "$TC"; fi
  rm -rf -- "$T"
}
trap cleanup EXIT

case "$TIER" in
  fuse-sudo | nfs-sudo) ;;
  *)
    echo "usage: overlay-review-host.sh <stoop-binary> fuse-sudo|nfs-sudo" >&2
    exit 2
    ;;
esac
if [ "$(id -u)" -eq 0 ]; then
  echo "FAIL preconditions run as an unprivileged user: root passes the permission cases"
  exit 1
fi
if ! command -v cc >/dev/null 2>&1; then
  echo "FAIL preconditions a C compiler is required for the directory probe"
  exit 1
fi

# begin <case>: a fresh work tree and proof store for one case.
begin() {
  case_name="$1"
  case_why=
  W="$T/$case_name/work"
  mkdir -p "$W" "$T/$case_name/store"
}

# bad <why>: records the first reason the case failed and prints the detail.
bad() {
  fail=1
  if [ -z "$case_why" ]; then case_why="$1"; fi
  echo "  $1"
}

finish() {
  if [ -z "$case_why" ]; then
    echo "PASS $case_name"
  else
    echo "FAIL $case_name $case_why"
  fi
}

# show <log>: the last lines of a log, indented, so a failed run explains itself.
show() {
  tail -n 8 "$1" | sed 's/^/    | /'
}

# clean <path>...: removes what a case writes, so no run reads an earlier answer.
clean() {
  (cd "$W" && rm -rf -- "$@")
}

# native <name> <command>: runs the command outside stoop in the case directory and saves its
# result as <name>.native. The overlay's last result is kept in place, so a stale answer stays
# visible to the comparison that follows.
native() {
  local name="$1" command="$2"
  local keep="$T/$case_name/kept.result"
  if [ -f "$W/result" ]; then cp -f -- "$W/result" "$keep"; fi
  rm -f -- "$W/result"
  if ! (cd "$W" && sh -c "$command") \
    >"$T/$case_name/$name.native.out" 2>"$T/$case_name/$name.native.err"; then
    bad "native $name exited non-zero"
    show "$T/$case_name/$name.native.err"
  fi
  if [ -f "$W/result" ]; then
    mv -f -- "$W/result" "$T/$case_name/$name.native"
  else
    bad "native $name wrote no result"
    : >"$T/$case_name/$name.native"
  fi
  if [ -f "$keep" ]; then mv -f -- "$keep" "$W/result"; fi
}

# stoop_run <iteration> <tier> <command> [soft descriptor limit]: one observed run.
stoop_run() {
  local iteration="$1" tier="$2" command="$3" limit="${4:-}"
  local out="$T/$case_name/$iteration" guard=
  if [ -n "$limit" ]; then guard="ulimit -n $limit && "; fi
  (cd "$W" && env -u STOOP_OFF -u STOOP_FULL STOOP_DEBUG=1 STOOP_OVERLAY_TIERS="$tier" \
    sh -c "${guard}exec \"\$0\" run --root \"\$1\" --store \"\$2\" --observer overlay --key review-$case_name -- /bin/sh -c \"\$3\"" \
    "$BIN" "$W" "$T/$case_name/store" "$command") >"$out.out" 2>"$out.err"
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    bad "run $iteration exited $rc"
    show "$out.err"
  fi
  if [ -f "$W/result" ]; then cp -f -- "$W/result" "$out.result"; fi
}

# expect_tier <iteration> <tier>: the run started the named tier, as its log says.
expect_tier() {
  local log="$T/$case_name/$1.err"
  if ! grep -Eq "^stoop: overlay frontend=[a-z]+ tier=$2\$" "$log"; then
    bad "run $1 did not start the $2 tier"
    show "$log"
  fi
}

# expect_recorded <iteration>: the run recorded a proof.
expect_recorded() {
  local log="$T/$case_name/$1.err"
  if ! grep -q '^stoop: recorded ' "$log"; then
    bad "run $1 was not recorded"
    show "$log"
  fi
}

# expect_skip <iteration>: the run skipped because nothing it read had changed.
expect_skip() {
  local log="$T/$case_name/$1.err"
  if ! grep -q '^stoop: skip ' "$log"; then
    bad "run $1 did not skip although nothing it read changed"
    show "$log"
  fi
}

# expect_result <iteration> <native name>: the overlay's result equals the native result.
expect_result() {
  local got="$T/$case_name/$1.result" want="$T/$case_name/$2.native"
  if [ ! -f "$got" ]; then
    bad "run $1 wrote no result"
  elif ! cmp -s -- "$got" "$want"; then
    bad "run $1 result differs from native $2"
    echo "    native:  $(tr '\n' '|' <"$want")"
    echo "    overlay: $(tr '\n' '|' <"$got")"
  fi
}

# build_probe: opens a directory, creates a name through the open descriptor, then reads the
# entries for the first time, the order a command uses to choose its result.
build_probe() {
  cat >"$T/dirprobe.c" <<'C_SOURCE'
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
  if (argc != 3) return 2;
  DIR *dir = opendir(argv[1]);
  if (dir == NULL) {
    perror("opendir");
    return 3;
  }
  if (strcmp(argv[2], "-") != 0) {
    int fd = openat(dirfd(dir), argv[2], O_CREAT | O_WRONLY, 0644);
    if (fd < 0) {
      perror("create");
      return 4;
    }
    close(fd);
  }
  struct dirent *entry;
  while ((entry = readdir(dir)) != NULL) printf("%s\n", entry->d_name);
  closedir(dir);
  return 0;
}
C_SOURCE
  cc -o "$W/dirprobe" "$T/dirprobe.c" || bad "cannot compile the directory probe"
}

# make_big: 300 children, more than the descriptor limit used below.
make_big() {
  mkdir -p "$W/big"
  local i
  for i in $(seq -w 1 300); do printf '%s\n' "$i" >"$W/big/e$i"; done
}

# F12: a directory that can be searched but not read must still resolve, as native stat does.
case_f12() {
  begin f12-searchable-unreadable
  mkdir -p "$W/fixtures"
  printf 'present\n' >"$W/fixtures/config"
  chmod 0111 "$W/fixtures"
  local command='if test -f fixtures/config; then echo yes; else echo no; fi > result'
  native before "$command"
  clean result
  stoop_run 1 "$TIER" "$command"
  expect_tier 1 "$TIER"
  expect_recorded 1
  expect_result 1 before
  chmod 0755 "$W/fixtures"
  native after "$command"
  stoop_run 2 "$TIER" "$command"
  expect_tier 2 "$TIER"
  expect_result 2 after
  finish
}

case_f12_control() {
  begin f12-control
  mkdir -p "$W/fixtures"
  printf 'present\n' >"$W/fixtures/config"
  local command='if test -f fixtures/config; then echo yes; else echo no; fi > result'
  native before "$command"
  clean result
  stoop_run 1 "$TIER" "$command"
  expect_tier 1 "$TIER"
  expect_recorded 1
  expect_result 1 before
  stoop_run 2 "$TIER" "$command"
  expect_tier 2 "$TIER"
  expect_skip 2
  expect_result 2 before
  finish
}

# F13: a name created after OPENDIR must appear in the first READDIR, as on the lower file system.
case_f13() {
  begin f13-create-after-opendir
  mkdir -p "$W/sub"
  printf 'x\n' >"$W/sub/existing"
  build_probe
  local command='./dirprobe sub created-after-open | sort > result'
  native before "$command"
  clean sub/created-after-open result
  stoop_run 1 "$TIER" "$command"
  expect_tier 1 "$TIER"
  expect_recorded 1
  expect_result 1 before
  finish
}

case_f13_control() {
  begin f13-control
  mkdir -p "$W/sub"
  printf 'x\n' >"$W/sub/existing"
  build_probe
  local command='./dirprobe sub - | sort > result'
  native before "$command"
  clean result
  stoop_run 1 "$TIER" "$command"
  expect_tier 1 "$TIER"
  expect_recorded 1
  expect_result 1 before
  stoop_run 2 "$TIER" "$command"
  expect_tier 2 "$TIER"
  expect_skip 2
  expect_result 2 before
  finish
}

# F14: a names-only listing must not exhaust descriptors, so a late entry still reads.
case_f14() {
  begin f14-names-only-descriptors
  make_big
  local command='ls big > listing; if cat big/e300 > result 2>/dev/null; then :; else echo failed > result; fi'
  native before "$command"
  clean listing result
  stoop_run 1 "$TIER" "$command" 128
  expect_tier 1 "$TIER"
  expect_recorded 1
  expect_result 1 before
  stoop_run 2 "$TIER" "$command"
  expect_tier 2 "$TIER"
  expect_result 2 before
  finish
}

case_f14_control() {
  begin f14-control
  make_big
  local command='ls big > listing; if cat big/e300 > result 2>/dev/null; then :; else echo failed > result; fi'
  native before "$command"
  clean listing result
  stoop_run 1 "$TIER" "$command"
  expect_tier 1 "$TIER"
  expect_recorded 1
  expect_result 1 before
  stoop_run 2 "$TIER" "$command"
  expect_tier 2 "$TIER"
  expect_skip 2
  expect_result 2 before
  finish
}

# F15: a created file, directory and fifo get the mode the command asked for under its umask.
case_f15() {
  begin f15-umask
  local command="umask 000; printf x > made-file; mkdir made-dir; mkfifo made-fifo; ln -s made-file made-link; { stat -c '%a %n' made-file made-dir made-fifo; ls -ld made-link | cut -c1-10; } > result"
  native before "$command"
  clean made-file made-dir made-fifo made-link result
  stoop_run 1 "$TIER" "$command"
  expect_tier 1 "$TIER"
  expect_recorded 1
  expect_result 1 before
  finish
}

case_f15_control() {
  begin f15-control
  local command="umask 022; printf x > made-file; mkdir made-dir; mkfifo made-fifo; ln -s made-file made-link; { stat -c '%a %n' made-file made-dir made-fifo; ls -ld made-link | cut -c1-10; } > result"
  native before "$command"
  clean made-file made-dir made-fifo made-link result
  stoop_run 1 "$TIER" "$command"
  expect_tier 1 "$TIER"
  expect_recorded 1
  expect_result 1 before
  stoop_run 2 "$TIER" "$command"
  expect_tier 2 "$TIER"
  expect_skip 2
  expect_result 2 before
  finish
}

# F7: a tool root on another device must report its own capacity, not the checkout's.
case_f7() {
  begin f7-export-statfs
  local cache
  if ! cache="$(mktemp -d /dev/shm/overlay-review-tc.XXXXXX)"; then
    bad "cannot create a tool cache in /dev/shm"
    finish
    return
  fi
  TC="$cache"
  mkdir -p "$TC/bin"
  export PATH="$TC/bin:$OLD_PATH" RUNNER_TOOL_CACHE="$TC"
  local command='{ stat -f -c %b "$RUNNER_TOOL_CACHE"; stat -f -c %b .; } > result'
  native before "$command"
  if [ "$(sed -n 1p "$T/$case_name/before.native")" = "$(sed -n 2p "$T/$case_name/before.native")" ]; then
    bad "setup: the tool cache and the checkout report the same total blocks"
  fi
  clean result
  stoop_run 1 "$TIER" "$command"
  expect_tier 1 "$TIER"
  expect_recorded 1
  expect_result 1 before
  export PATH="$OLD_PATH"
  unset RUNNER_TOOL_CACHE
  rm -rf -- "$TC"
  TC=
  finish
}

case_f7_control() {
  begin f7-control
  local command='stat -f -c %b . > result'
  native before "$command"
  clean result
  stoop_run 1 "$TIER" "$command"
  expect_tier 1 "$TIER"
  expect_recorded 1
  expect_result 1 before
  stoop_run 2 "$TIER" "$command"
  expect_tier 2 "$TIER"
  expect_skip 2
  expect_result 2 before
  finish
}

# F6: a real ._ file is an ordinary file on Linux, and writes to a new ._ name persist.
case_f6() {
  begin f6-appledouble
  printf 'real\n' >"$W/._config"
  local command='if test -f ._config && test "$(cat ._config)" = real; then echo yes; else echo no; fi > result; printf written > ._saved'
  native before "$command"
  clean result ._saved
  stoop_run 1 "$TIER" "$command"
  expect_tier 1 "$TIER"
  expect_recorded 1
  expect_result 1 before
  if [ "$(cat "$W/._saved" 2>/dev/null)" != written ]; then
    bad "._saved was not written through to the checkout"
  fi
  finish
}

case_f6_control() {
  begin f6-control
  printf 'real\n' >"$W/config-ordinary"
  local command='if test -f config-ordinary; then echo yes; else echo no; fi > result'
  native before "$command"
  clean result
  stoop_run 1 "$TIER" "$command"
  expect_tier 1 "$TIER"
  expect_recorded 1
  expect_result 1 before
  stoop_run 2 "$TIER" "$command"
  expect_tier 2 "$TIER"
  expect_skip 2
  expect_result 2 before
  finish
}

# A proof recorded on NFS must not be reused on FUSE after a ._ file appears.
case_f6_switch() {
  begin f6-switch
  local command='if test -f ._config; then echo yes; else echo no; fi > result'
  native absent "$command"
  clean result
  stoop_run 1 nfs-sudo "$command"
  expect_tier 1 nfs-sudo
  expect_recorded 1
  expect_result 1 absent
  printf 'real\n' >"$W/._config"
  native present "$command"
  stoop_run 2 fuse-sudo "$command"
  expect_tier 2 fuse-sudo
  expect_result 2 present
  finish
}

case_f12
case_f12_control
case_f13
case_f13_control
case_f14
case_f14_control
case_f15
case_f15_control
case_f7
case_f7_control
case_f6
case_f6_control
if [ "$TIER" = nfs-sudo ]; then case_f6_switch; fi

echo "overall: $([ "$fail" -eq 0 ] && echo PASS || echo FAIL)"
exit "$fail"

#!/usr/bin/env bash
# Run inside the restricted environment created by overlay-sandbox-proof.sh.
set -euo pipefail
umask 0002

base=$1
stoop=$2
mode=$3
mkdir -p "$base/w" "$base/store"
cd "$base/w"
git init -q .
printf 'sandbox input\n' > f
export STOOP_STORE="$base/store" STOOP_DEBUG=1 STOOP_REPORT=off

fail() {
  echo "FAIL $1" >&2
  if [ -f "$base/out" ]; then cat "$base/out" >&2; fi
  exit 1
}
require() {
  grep -Eq "$2" "$base/out" || fail "$1: missing $2"
}

# The checks are meaningful only if the requested sandbox restrictions took effect.
[ "$(awk '/^NoNewPrivs:/ {print $2}' /proc/self/status)" = 1 ] || fail 'sandbox no_new_privs'
[ "$(awk '/^CapBnd:/ {print $2}' /proc/self/status)" = 0000000000000000 ] || fail 'sandbox capability bounding set'
[ "$(id -u)" = "$STOOP_SANDBOX_UID" ] || fail 'sandbox user identity'
[ "$(id -g)" = "$STOOP_SANDBOX_GID" ] || fail 'sandbox group identity'
[ -z "$(awk '/^Groups:/ {$1=""; gsub(/[[:space:]]/, ""); print}' /proc/self/status)" ] || fail 'sandbox supplementary groups'
echo 'PASS sandbox restrictions'

if [ "$mode" = stock ]; then
  # Unavailable overlays must preserve the command's exit code and explain every tier.
  code=0
  STOOP_OVERLAY_TIERS=fuse-userns,fuse-sudo,nfs-sudo,fuse-host \
    "$stoop" run --root . --observer overlay --key unavailable -- \
    sh -c 'exit 7' >"$base/out" 2>&1 || code=$?
  [ "$code" = 7 ] || fail "unavailable exit status: expected 7, got $code"
  require 'unavailable fallback' 'stoop: not traced .*running without a proof'
  require 'overlay unavailable' '^stoop: overlay tier=fuse-host unavailable:'
  if grep -Eq 'overlay frontend=|^stoop: (recorded|skip) ' "$base/out"; then
    fail 'unavailable run unexpectedly started or reused an observer'
  fi
  require 'user namespace reason' 'overlay tier=fuse-userns unavailable: .*unprivileged user namespaces are restricted.*kernel[.]apparmor_restrict_unprivileged_userns=1'
  require 'fuse sudo reason' 'overlay tier=fuse-sudo unavailable: .*sudo cannot be used.*no_new_privs is set'
  require 'nfs sudo reason' 'overlay tier=nfs-sudo unavailable: .*sudo cannot be used.*no_new_privs is set'
  require 'host FUSE reason' 'overlay tier=fuse-host unavailable: .*fusermount3 could not mount FUSE'
  if grep -E 'overlay tier=fuse-sudo unavailable:.*NFS helper' "$base/out"; then
    fail 'FUSE sudo called its helper NFS'
  fi
  awk '/^stoop: overlay tier=.* unavailable:/ {print}' "$base/out"
  echo 'PASS unavailable overlay preserves exit 7 and reports all tier reasons'

  # ptrace is the independent observer control until the tracer is removed.
  "$stoop" run --root . --observer ptrace --key ptrace -- sh -c 'cat f' >"$base/out" 2>&1 || fail 'ptrace record command'
  require 'ptrace record' '^stoop: recorded [0-9]+ inputs for ptrace$'
  "$stoop" run --root . --observer ptrace --key ptrace -- sh -c 'cat f' >"$base/out" 2>&1 || fail 'ptrace skip command'
  require 'ptrace skip' '^stoop: skip ptrace:'
  echo 'PASS ptrace record and skip control'
elif [ "$mode" = lifted ]; then
  export STOOP_OVERLAY_TIERS=fuse-userns
  "$stoop" run --root . --observer overlay --key userns -- sh -c 'cat f' >"$base/out" 2>&1 || fail 'userns record command'
  require 'userns started' '^stoop: overlay frontend=fuse tier=fuse-userns$'
  require 'userns record' '^stoop: recorded [0-9]+ inputs for userns$'
  "$stoop" run --root . --observer overlay --key userns -- sh -c 'cat f' >"$base/out" 2>&1 || fail 'userns skip command'
  require 'userns skip' '^stoop: skip userns:'
  echo 'PASS lifted user namespace record and skip'
else
  fail "unknown sandbox mode: $mode"
fi

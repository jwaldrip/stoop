#!/usr/bin/env bash
# Exercise overlay tier selection inside a no-new-privileges CI sandbox.
set -euo pipefail

stoop=$(readlink -f "$1")
here=$(cd "$(dirname "$0")" && pwd)
uid=$(id -u)
base=$(mktemp -d "${RUNNER_TEMP:-/tmp}/stoop-sandbox.XXXXXX")
netns="stoop-sandbox-$$"
chmod 0755 "$base"
for case_dir in stock lifted; do
  mkdir -p "$base/$case_dir"
  chmod 0777 "$base/$case_dir"
done
cleanup() {
  sudo -n ip netns del "$netns" 2>/dev/null || true
  sudo -n rm -rf "$base"
}
trap cleanup EXIT

sudo -n ip netns add "$netns"
sudo -n ip -n "$netns" link set lo up
in_sandbox() {
  sudo -n unshare --mount --propagation private -- \
    nsenter --net="/run/netns/$netns" -- \
    setpriv --reuid="$uid" --regid=nogroup --clear-groups \
      --inh-caps=-all --bounding-set=-all --no-new-privs -- \
    env -i PATH="$PATH" HOME="$HOME" STOOP_SANDBOX_UID="$uid" \
      STOOP_SANDBOX_GID="$(getent group nogroup | cut -d: -f3)" "$@"
}

restriction=$(sysctl -n kernel.apparmor_restrict_unprivileged_userns)
if [ "$restriction" != 1 ]; then
  echo "FAIL stock sandbox: expected kernel.apparmor_restrict_unprivileged_userns=1, got $restriction" >&2
  exit 1
fi
in_sandbox bash "$here/overlay-sandbox-proof-inner.sh" "$base/stock" "$stoop" stock
sudo -n sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
if [ "$(sysctl -n kernel.apparmor_restrict_unprivileged_userns)" != 0 ]; then
  echo 'FAIL lifted sandbox: AppArmor restriction remains enabled' >&2
  exit 1
fi
in_sandbox bash "$here/overlay-sandbox-proof-inner.sh" "$base/lifted" "$stoop" lifted
echo 'overall: PASS'

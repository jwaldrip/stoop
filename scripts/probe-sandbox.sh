#!/usr/bin/env bash
# Probe, never merged.
# Question: can the overlay start when stoop runs INSIDE the monorepo's CI sandbox?
# The sandbox line is the one in phoneware/monorepo scripts/ci-sandbox.sh (main, lines 195 and 226-229):
#   unshare --mount --propagation private
#   nsenter --net=/run/netns/<ns>
#   setpriv --reuid=<runner> --regid=nogroup --clear-groups --inh-caps=-all --bounding-set=-all --no-new-privs
#   env -i ...
# usage: probe-sandbox.sh <stoop binary>
set -u
stoop=$(readlink -f "$1")
here=$(cd "$(dirname "$0")" && pwd)
uid=$(id -u)
base=$(mktemp -d "${RUNNER_TEMP:-/tmp}/sandbox.XXXXXX")
chmod 0755 "$base"

sudo -n ip netns add ci-sandbox 2>/dev/null
sudo -n ip -n ci-sandbox link set lo up

fresh() { # fresh <name>: a checkout the sandboxed gid can use
  local d="$base/$1"
  mkdir -p "$d/w" "$d/store"
  ( cd "$d/w" && git init -q . && echo x > f )
  chmod -R a+rwX "$d"
  echo "$d"
}

in_sandbox() {
  sudo -n unshare --mount --propagation private -- \
    nsenter --net=/run/netns/ci-sandbox -- \
    setpriv --reuid="$uid" --regid=nogroup --clear-groups \
      --inh-caps=-all --bounding-set=-all --no-new-privs -- \
    env -i PATH="$PATH" HOME="$HOME" "$@"
}

case_run() { # case_run <label> <plain|sandbox> <tier or -> <observer>
  local label=$1 where=$2 tier=$3 observer=$4 d
  d=$(fresh "$label")
  echo "CASE $label where=$where tier=$tier observer=$observer"
  if [ "$where" = sandbox ]; then
    in_sandbox bash "$here/probe-sandbox-inner.sh" "$d" "$tier" "$stoop" "$observer"
  else
    bash "$here/probe-sandbox-inner.sh" "$d" "$tier" "$stoop" "$observer"
  fi
}

echo "== AppArmor restriction on unprivileged user namespaces: $(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null || echo absent)"
case_run control-plain-default plain - overlay
case_run sandbox-ptrace sandbox - ptrace
case_run sandbox-default sandbox - overlay
for tier in fuse-userns fuse-sudo nfs-sudo fuse-host; do
  case_run "sandbox-$tier" sandbox "$tier" overlay
done

sudo -n sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null
echo "== AppArmor restriction lifted: $(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null || echo absent)"
case_run lifted-sandbox-default sandbox - overlay
case_run lifted-sandbox-fuse-userns sandbox fuse-userns overlay
case_run lifted-plain-fuse-userns plain fuse-userns overlay

echo "mounts left: $(grep -cE ' - (nfs|fuse\.stoop|fuse) ' /proc/self/mountinfo || true)"
sudo -n rm -rf "$base" 2>/dev/null
exit 0

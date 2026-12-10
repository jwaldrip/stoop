#!/usr/bin/env bash
set -euo pipefail
binary=$(realpath "${1:?usage: f14r-probe.sh STOOP RUNNER}")
runner=${2:?usage: f14r-probe.sh STOOP RUNNER}
base="$RUNNER_TEMP/f14r-probe"
script="$GITHUB_WORKSPACE/scripts/matrix/f14r_probe.py"
python_bin=$(command -v python)
uid=$(id -u)
watcher=""
created=0
original=""
mkdir "$base"
# shellcheck disable=SC2329
cleanup() {
  if [[ -n "$watcher" ]]; then
    : > "$base/lifted/watch/stop"
    wait "$watcher" || true
  fi
  if [[ -n "$original" ]]; then
    sudo -n sysctl -w "kernel.apparmor_restrict_unprivileged_userns=$original" >/dev/null || true
  fi
  if [[ "$created" == 1 ]]; then sudo -n ip netns delete ci-sandbox || true; fi
}
trap cleanup EXIT
python "$script" prepare --seed "$base/seed" --work "$base" --runner "$runner"
sudo -n ip netns add ci-sandbox
created=1
sudo -n ip -n ci-sandbox link set lo up
original=$(sysctl -n kernel.apparmor_restrict_unprivileged_userns)
sudo -n sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
mkdir -p "$base/lifted/tmp" "$base/lifted/watch"
sudo -n "$python_bin" -B "$script" watch --work "$base/lifted" --runner "$runner" --parent "$$" &
watcher=$!
status=0
sudo -n unshare --mount --propagation private -- \
  nsenter --net=/run/netns/ci-sandbox -- \
  setpriv --reuid="$uid" --regid=nogroup --clear-groups \
    --inh-caps=-all --bounding-set=-all --no-new-privs -- \
  env -i PATH="$PATH" HOME="$HOME" RUNNER_TEMP="$RUNNER_TEMP" \
    TMPDIR="$base/lifted/tmp" GITHUB_WORKSPACE="$GITHUB_WORKSPACE" \
    MATRIX_CARGO_TARGET="$CARGO_TARGET_DIR" MATRIX_RESOURCE_HOLD=1 PYTHONDONTWRITEBYTECODE=1 \
    "$python_bin" "$script" phase --binary "$binary" --seed "$base/seed" \
    --work "$base/lifted" --runner "$runner" --phase lifted --watch "$base/lifted/watch" || status=$?
: > "$base/lifted/watch/stop"
wait "$watcher" || true
watcher=""
if [[ -f "$base/lifted/sandbox-/lifted.json" ]]; then
  jq '{runner, phase, failures, rows: [.rows[] | {workload, ptrace, overlay}]}' "$base/lifted/sandbox-/lifted.json"
fi
exit "$status"

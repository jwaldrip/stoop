#!/usr/bin/env bash
set -euo pipefail

binary=$(realpath "${1:?usage: sandbox.sh STOOP RUNNER}")
runner=${2:?usage: sandbox.sh STOOP RUNNER}
base="$RUNNER_TEMP/matrix-sandbox"
script="$GITHUB_WORKSPACE/scripts/matrix/sandbox.py"
python_bin=$(command -v python)
uid=$(id -u)
created=0
changed=0
original=""
mkdir "$base"

cleanup() {
  if [[ "$changed" == 1 ]]; then
    sudo -n sysctl -w "kernel.apparmor_restrict_unprivileged_userns=$original" >/dev/null || true
  fi
  if [[ "$created" == 1 ]]; then
    sudo -n ip netns delete ci-sandbox || true
  fi
}
trap cleanup EXIT

python "$script" prepare --seed "$base/seed" --work "$base" --runner "$runner"

failure() {
  local phase=$1 reason=$2
  python "$script" failure --phase "$phase" --work "$base/$phase" --runner "$runner" --reason "$reason"
}

in_sandbox() {
  local phase=$1 watcher status=0
  mkdir -p "$base/$phase/tmp" "$base/$phase/watch"
  sudo -n "$python_bin" -B "$script" watch --work "$base/$phase" --runner "$runner" --parent "$$" &
  watcher=$!
  sudo -n unshare --mount --propagation private -- \
    nsenter --net=/run/netns/ci-sandbox -- \
    setpriv --reuid="$uid" --regid=nogroup --clear-groups \
      --inh-caps=-all --bounding-set=-all --no-new-privs -- \
    env -i PATH="$PATH" HOME="$HOME" RUNNER_TEMP="$RUNNER_TEMP" \
      TMPDIR="$base/$phase/tmp" GITHUB_WORKSPACE="$GITHUB_WORKSPACE" \
      MATRIX_TARGET_SHA="${MATRIX_TARGET_SHA:-}" \
      MATRIX_CARGO_TARGET="$CARGO_TARGET_DIR" PYTHONDONTWRITEBYTECODE=1 \
      "$python_bin" "$script" phase --binary "$binary" --seed "$base/seed" \
      --work "$base/$phase" --runner "$runner" --phase "$phase" --watch "$base/$phase/watch" || status=$?
  : > "$base/$phase/watch/stop"
  wait "$watcher" || true
  return "$status"
}

if ! sudo -n ip netns add ci-sandbox; then
  failure stock "could not create the network namespace"
  failure lifted "could not create the network namespace"
else
  created=1
  if ! sudo -n ip -n ci-sandbox link set lo up; then
    failure stock "could not enable namespace loopback"
    failure lifted "could not enable namespace loopback"
  else
    original=$(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null || true)
    printf 'Stock unprivileged-userns restriction: %s\n' "${original:-unavailable}"
    if ! in_sandbox stock; then
      failure stock "sandbox driver did not complete"
    fi
    if [[ -z "$original" ]] || ! sudo -n sysctl -w kernel.apparmor_restrict_unprivileged_userns=0; then
      failure lifted "could not lift the unprivileged-userns restriction"
    else
      changed=1
      if ! in_sandbox lifted; then
        failure lifted "sandbox driver did not complete"
      fi
    fi
  fi
fi
python "$script" merge --work "$base" --runner "$runner"

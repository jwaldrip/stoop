#!/bin/sh
# The control for the secret guard. The command writes the value of a variable with a secret's name
# into a declared output, so the guard must refuse the capture: the proof is recorded without
# outputs and no byte is stored. The record job holds the same shape with a name the guard does not
# take for a secret, and its output is captured.
# The store paths and the outputs relay come from what the action exported.
set -eu
stoop_bin="$(command -v stoop)"
# shellcheck disable=SC2016 # the inner shell expands the variable, not this one
exec env -i PATH=/usr/bin:/bin \
  GITHUB_WORKSPACE="${GITHUB_WORKSPACE:?}" \
  RUNNER_TEMP="${RUNNER_TEMP:?}" \
  E2E_GUARD_TOKEN="${E2E_GUARD_TOKEN:?}" \
  STOOP_STORE="${STOOP_STORE:?}" \
  STOOP_OUTPUTS_STORE="${STOOP_OUTPUTS_STORE:?}" \
  STOOP_OUTPUTS_RELAY="${STOOP_OUTPUTS_RELAY:?}" \
  STOOP_LEARN_VOLATILE=0 \
  "$stoop_bin" run --key outputs-e2e-guard --restore out \
    --ignore /etc --ignore /bin --ignore /lib --ignore /lib64 \
    --ignore /sbin --ignore /usr --ignore /opt \
    -- sh -c 'mkdir -p out && printf "run %s\n" "$E2E_GUARD_TOKEN" > out/a'

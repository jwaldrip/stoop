#!/bin/sh
# Runs the fixture command through stoop with a small, fixed environment, so that two runner hosts
# record and judge the same proof. The proof store, the outputs store and the outputs relay come
# from what the action exported.
# E2E_KEY names the proof, so a second recording of the same outputs can be a different proof.
set -eu
stoop_bin="$(command -v stoop)"
exec env -i PATH=/usr/bin:/bin \
  GITHUB_WORKSPACE="${GITHUB_WORKSPACE:?}" \
  RUNNER_TEMP="${RUNNER_TEMP:?}" \
  E2E_NONCE="${E2E_NONCE:?}" \
  STOOP_STORE="${STOOP_STORE:?}" \
  STOOP_OUTPUTS_STORE="${STOOP_OUTPUTS_STORE:?}" \
  STOOP_OUTPUTS_RELAY="${STOOP_OUTPUTS_RELAY:?}" \
  STOOP_LEARN_VOLATILE=0 \
  ${STOOP_LOOKUP_TIMEOUT:+STOOP_LOOKUP_TIMEOUT=$STOOP_LOOKUP_TIMEOUT} \
  ${STOOP_NO_RECORD:+STOOP_NO_RECORD=$STOOP_NO_RECORD} \
  ${STOOP_DROP_ON_FAILURE:+STOOP_DROP_ON_FAILURE=$STOOP_DROP_ON_FAILURE} \
  "$stoop_bin" run --key "${E2E_KEY:-outputs-e2e}" --restore out --ignore .e2e-marker \
    --ignore /etc --ignore /bin --ignore /lib --ignore /lib64 \
    --ignore /sbin --ignore /usr --ignore /opt \
    -- ./action/fixtures/outputs-e2e-command.sh

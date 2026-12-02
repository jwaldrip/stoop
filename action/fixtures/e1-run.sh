#!/bin/sh
set -eu
# The fixture writes fixed text. Runner hosts can differ in their system files.
exec env -i PATH=/usr/bin:/bin \
  GITHUB_ACTIONS="${GITHUB_ACTIONS:-}" \
  GITHUB_WORKSPACE="${GITHUB_WORKSPACE:-}" \
  RUNNER_TEMP="${RUNNER_TEMP:?}" \
  STOOP_STORE="${STOOP_STORE:?}" \
  STOOP_LEARN_VOLATILE=0 \
  STOOP_NO_RECORD="${STOOP_NO_RECORD:-0}" \
  target/release/stoop run --key e1-forged --ignore .e1-marker \
    --ignore /etc --ignore /bin --ignore /lib --ignore /lib64 \
    --ignore /sbin --ignore /usr --ignore /opt \
    -- ./action/fixtures/e1-command.sh

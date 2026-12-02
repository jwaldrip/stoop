#!/bin/sh
set -eu
# Runner jobs and action setup add different environment variables and PATH entries.
exec env -i PATH=/usr/bin:/bin \
  GITHUB_ACTIONS="${GITHUB_ACTIONS:-}" \
  GITHUB_WORKSPACE="${GITHUB_WORKSPACE:-}" \
  RUNNER_TEMP="${RUNNER_TEMP:?}" \
  STOOP_STORE="${STOOP_STORE:?}" \
  STOOP_LEARN_VOLATILE=0 \
  STOOP_NO_RECORD="${STOOP_NO_RECORD:-0}" \
  target/release/stoop run --key e1-forged --ignore .e1-marker -- ./action/fixtures/e1-command.sh

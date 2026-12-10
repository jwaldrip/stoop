#!/usr/bin/env bash
set -eu
printf 'matrix paired shell: %s\n' "${GITHUB_ACTION:-unknown}"
exec python "$GITHUB_WORKSPACE/scripts/matrix/portable_pair.py" "$@"

#!/usr/bin/env bash
set -eu
exec python "$GITHUB_WORKSPACE/scripts/matrix/portable_pair.py" "$@"

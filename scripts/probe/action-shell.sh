#!/usr/bin/env bash
set -euo pipefail
observer="$1"
shift
exec "$RUNNER_TEMP/reuse-seed/stoop" sh --observer "$observer" --store "$RUNNER_TEMP/file-command-store" "$@"

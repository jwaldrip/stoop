#!/bin/sh
# Emit one protocol v1 event for the fake runtime used by stoop's tests.
exec python3 "$(dirname "$0")/emit.py" "$@"

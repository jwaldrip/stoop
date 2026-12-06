#!/bin/sh
# Emit one protocol v1 event for the fake runtime used by stoop's tests.
case "$0" in
  */*) directory=${0%/*} ;;
  *) directory=. ;;
esac
python3 "$directory/emit.py" "$@"
status=$?
exit "$status"

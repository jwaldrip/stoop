#!/usr/bin/env bash
# Compare only DNS inputs, allowing unrelated changes on main.
set -euo pipefail
: "${GITHUB_SHA:?GITHUB_SHA is required}"
git fetch --no-tags origin refs/heads/main
git diff --quiet "$GITHUB_SHA" FETCH_HEAD -- deploy/terraform .github/workflows/terraform-dns.yml || {
  printf 'DNS input tree differs from current main; refusing superseded run.\n' >&2
  exit 1
}
printf 'DNS input tree matches current main.\n'

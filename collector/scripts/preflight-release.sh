#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 || ! "$1" =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ || ! "$2" =~ ^[0-9a-f]{40}$ || -z "${GITHUB_OUTPUT:-}" ]]; then
  echo 'usage: preflight-release.sh PROJECT_ID COMMIT' >&2
  exit 2
fi
project=$1
commit=$2
listed="$(gcloud run services list --project "$project" --region us-central1 --format=json)"
count="$(jq -er 'if type == "array" then [.[] | select(.metadata.name == "stoop-metrics")] | length else error("invalid service list") end' <<< "$listed")"
if [[ "$count" == '0' ]]; then
  printf 'deploy=true\nbootstrap=true\n' >> "$GITHUB_OUTPUT"
  exit 0
fi
if [[ "$count" != '1' ]]; then
  echo 'Unexpected number of collector services.' >&2
  exit 1
fi
live="$(jq -er '.[] | select(.metadata.name == "stoop-metrics") | .metadata.labels["stoop-commit"] | select(type == "string")' <<< "$listed")"
if [[ ! "$live" =~ ^[0-9a-f]{40}$ ]] || ! git cat-file -e "${live}^{commit}"; then
  echo 'Existing collector commit is invalid or unavailable.' >&2
  exit 1
fi
if [[ "$live" != "$commit" ]] && git merge-base --is-ancestor "$commit" "$live"; then
  printf 'deploy=false\nbootstrap=false\n' >> "$GITHUB_OUTPUT"
  exit 0
fi
if ! git merge-base --is-ancestor "$live" "$commit"; then
  echo 'Serving and requested commits have diverged.' >&2
  exit 1
fi
printf 'deploy=true\n' >> "$GITHUB_OUTPUT"
if git diff --quiet "$live" "$commit" -- collector/terraform/bootstrap/ collector/terraform/contract/ collector/terraform/check-plan.py; then
  printf 'bootstrap=false\n' >> "$GITHUB_OUTPUT"
else
  result=$?
  if [[ "$result" != '1' ]]; then
    echo 'Unable to compare bootstrap inputs.' >&2
    exit "$result"
  fi
  printf 'bootstrap=true\n' >> "$GITHUB_OUTPUT"
fi

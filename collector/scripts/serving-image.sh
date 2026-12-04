#!/usr/bin/env bash
set -euo pipefail
if [[ $# != 1 || ! "$1" =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ ]]; then
  echo 'usage: serving-image.sh PROJECT_ID' >&2
  exit 2
fi
project=$1
repo="us-central1-docker.pkg.dev/$project/collector/stoop-metrics"
listed="$(gcloud run services list --project "$project" --region us-central1 --format=json)"
count="$(jq -er 'if type == "array" then [.[] | select(.metadata.name == "stoop-metrics")] | length else error("invalid service list") end' <<< "$listed")"
if [[ "$count" == '0' ]]; then
  echo 'none'
  exit 0
fi
if [[ "$count" != '1' ]]; then
  echo 'Unexpected number of collector services.' >&2
  exit 1
fi
service="$(gcloud run services describe stoop-metrics --project "$project" --region us-central1 --format=json)"
revision="$(jq -er '.status.latestReadyRevisionName | select(type == "string" and length > 0)' <<< "$service")"
if [[ ! "$revision" =~ ^[a-z][a-z0-9-]*$ ]]; then
  echo 'Invalid ready revision.' >&2
  exit 1
fi
jq -e --arg revision "$revision" '
  .status.latestCreatedRevisionName == $revision and
  any(.status.conditions[]?; .type == "Ready" and .status == "True") and
  ([.status.traffic[]? | select((.percent // 0) > 0)] |
    length == 1 and .[0].revisionName == $revision and .[0].percent == 100)
' <<< "$service" > /dev/null
item="$(gcloud run revisions describe "$revision" --project "$project" --region us-central1 --format=json)"
image="$(jq -er --arg revision "$revision" 'select(.metadata.name == $revision) | .spec.containers | select(length == 1) | .[0].image' <<< "$item")"
if [[ "$image" != "$repo"@sha256:* ]]; then
  echo 'Serving image is outside the collector repository.' >&2
  exit 1
fi
digest=${image#"$repo"@}
if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo 'Serving image is not pinned to a digest.' >&2
  exit 1
fi
printf '%s\n' "$digest"

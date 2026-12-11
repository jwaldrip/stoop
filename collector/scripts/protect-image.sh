#!/usr/bin/env bash
# Protect an image from registry cleanup with a tag that is created once and never moved.
# The deploy identity holds roles/artifactregistry.writer, which can create and read tags
# but not delete them, and `gcloud artifacts docker tags add` deletes an existing tag
# before recreating it. The tag name therefore carries the digest, so a tag is only ever
# created, never re-pointed. The cleanup policy keeps every tag with the serving, rollback
# or candidate prefix.
set -euo pipefail

if [[ $# != 3 ]]; then
  echo 'usage: protect-image.sh REPOSITORY DIGEST TAG' >&2
  exit 2
fi
repo=$1
digest=$2
kind=$3
if [[ ! "$repo" =~ ^us-central1-docker\.pkg\.dev/[a-z][a-z0-9-]{4,28}[a-z0-9]/collector/stoop-metrics$ ]] || [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || [[ "$kind" != 'serving' && "$kind" != 'rollback' && "$kind" != 'candidate' ]]; then
  echo 'Invalid image or retention tag.' >&2
  exit 2
fi
tag="$kind-${digest#sha256:}"

read_tag() {
  local listed
  listed="$(gcloud artifacts docker tags list "$repo" --format=json)"
  jq -er --arg tag "$tag" '
    if type != "array" or any(.[]; (.tag | type) != "string" or (.version | type) != "string") then
      error("invalid tag listing")
    else
      [.[] | select(.tag | endswith("/tags/" + $tag)) | .version] |
      if length > 1 then error("duplicate tag") elif length == 0 then "" else .[0] end
    end
  ' <<< "$listed"
}

actual="$(read_tag)"
if [[ "$actual" == */versions/"$digest" ]]; then
  echo "Retention tag $tag already protects the digest."
  exit 0
fi
if [[ -n "$actual" ]]; then
  # Moving a tag needs tags.delete, which the deploy identity must not hold.
  echo "Retention tag $tag already points at a different image." >&2
  exit 1
fi
gcloud artifacts docker tags add "$repo@$digest" "$repo:$tag" --quiet
actual="$(read_tag)"
if [[ "$actual" != */versions/"$digest" ]]; then
  echo 'Retention tag readback failed.' >&2
  exit 1
fi
echo "Retention tag $tag protects the digest."

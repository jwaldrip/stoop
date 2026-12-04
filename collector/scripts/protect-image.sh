#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 3 ]]; then
  echo 'usage: protect-image.sh REPOSITORY DIGEST TAG' >&2
  exit 2
fi
repo=$1
digest=$2
tag=$3
if [[ ! "$repo" =~ ^us-central1-docker\.pkg\.dev/[a-z][a-z0-9-]{4,28}[a-z0-9]/collector/stoop-metrics$ ]] || [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || [[ "$tag" != 'serving' && "$tag" != 'rollback' && "$tag" != 'candidate' ]]; then
  echo 'Invalid image or retention tag.' >&2
  exit 2
fi

read_tag() {
  local listed
  listed="$(gcloud artifacts docker tags list "$repo" --format=json)"
  jq -er --arg tag "$tag" '
    if type != "array" or any(.[]; (.name | type) != "string" or (.version | type) != "string") then
      error("invalid tag listing")
    else
      [.[] | select(.name | endswith("/tags/" + $tag)) | .version] |
      if length > 1 then error("duplicate tag") elif length == 0 then "" else .[0] end
    end
  ' <<< "$listed"
}

actual="$(read_tag)"
if [[ "$actual" == */versions/"$digest" ]]; then
  echo "Retention tag $tag already protects the digest."
  exit 0
fi
# Repoint the mutable tag, then read it back. Image references remain digests.
gcloud artifacts docker tags add "$repo@$digest" "$repo:$tag" --quiet
actual="$(read_tag)"
if [[ "$actual" != */versions/"$digest" ]]; then
  echo 'Retention tag readback failed.' >&2
  exit 1
fi
echo "Retention tag $tag protects the digest."

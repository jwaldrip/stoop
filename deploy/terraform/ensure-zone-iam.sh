#!/usr/bin/env bash
# Add missing zone bindings with a version-3 policy and optimistic concurrency.
set +x
set -euo pipefail
account=jason@waldrip.net
project=waldrip-net
zone=stoop-build
root=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/stoop-dns-zone-iam.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
umask 077

read_policy() {
  local token
  token=$(gcloud auth print-access-token --account="$account")
  [[ -n "$token" ]] || { printf 'Cannot obtain owner access token.\n' >&2; return 1; }
  if ! curl --fail --silent --show-error --request POST \
      --config <(printf 'header = "Authorization: Bearer %s"\n' "$token") \
      --header 'Content-Type: application/json' --data '{"options":{"requestedPolicyVersion":3}}' \
      "https://dns.googleapis.com/dns/v1/projects/$project/managedZones/$zone:getIamPolicy" > "$tmp/policy.json"; then
    unset token
    return 1
  fi
  unset token
}

for attempt in 1 2; do
  read_policy
  if python3 "$root/merge-zone-iam.py" "$tmp/policy.json" "$tmp/merged.json"; then
    if gcloud dns managed-zones set-iam-policy "$zone" --policy-file="$tmp/merged.json" \
        --project="$project" --account="$account" > "$tmp/result.json" 2> "$tmp/error"; then
      break
    fi
    if [[ "$attempt" == 1 ]] && python3 - "$tmp/error" <<'PY'
from pathlib import Path
import re, sys
text = Path(sys.argv[1]).read_text().lower()
sys.exit(0 if re.search(r'etag|stale|precondition|conditionnotmet|concurrent.{0,20}policy|\baborted\b|\b412\b', text) else 1)
PY
    then
      printf 'Zone IAM etag changed; reading and merging once more.\n'
      continue
    fi
    printf 'Zone IAM update failed; no further retry.\n' >&2
    python3 - "$tmp/error" <<'PY'
from pathlib import Path
import sys
sys.stderr.write(Path(sys.argv[1]).read_text())
PY
    exit 1
  else
    status=$?
    [[ "$status" == 3 ]] || exit "$status"
    break
  fi
done
read_policy
if python3 "$root/merge-zone-iam.py" "$tmp/policy.json" "$tmp/check.json"; then
  printf 'Zone IAM readback is missing the requested bindings.\n' >&2
  exit 1
else
  status=$?
  [[ "$status" == 3 ]] || exit "$status"
fi
python3 - "$tmp/policy.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as stream:
    print(json.dumps(json.load(stream), indent=2, sort_keys=True))
PY

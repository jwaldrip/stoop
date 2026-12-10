#!/usr/bin/env bash
# Owner-only bootstrap. Safe to rerun; it never changes the GitHub environment.
set +x
set -euo pipefail
ACCOUNT=jason@waldrip.net
PROJECT=waldrip-net
BUCKET=stoop-build-dns-tfstate
ZONE=stoop-build
REPO=jwaldrip/stoop
WORKFLOW="$REPO/.github/workflows/terraform-dns.yml@refs/heads/main"
ROOT=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/stoop-dns-owner.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
umask 077

exists() {
  local output=$1
  shift
  if "$@" --format=json > "$output" 2> "$tmp/error"; then return 0; fi
  if python3 - "$tmp/error" <<'PY'
from pathlib import Path
import re, sys
s = Path(sys.argv[1]).read_text().lower()
sys.exit(0 if re.search(r'not_found|\b404\b|was not found|does not exist', s) else 1)
PY
  then return 1; fi
  printf 'Read failed, refusing to treat it as absence:\n' >&2
  python3 - "$tmp/error" <<'PY'
from pathlib import Path
import sys
sys.stderr.write(Path(sys.argv[1]).read_text())
PY
  exit 1
}

has_binding() {
  python3 - "$1" "$2" "$3" <<'PY'
import json, sys
with open(sys.argv[1], encoding='utf-8') as f: policy=json.load(f)
bindings=policy.get('bindings', [])
if not isinstance(bindings, list) or any(not isinstance(b, dict) or not isinstance(b.get('members'), list) for b in bindings):
    raise SystemExit('Malformed IAM bindings; stop.')
sys.exit(0 if any(b.get('role') == sys.argv[2] and not b.get('condition') and
                  sys.argv[3] in b.get('members', []) for b in bindings) else 3)
PY
}

number=$(gcloud projects describe "$PROJECT" --account="$ACCOUNT" --format='value(projectNumber)')
[[ "$number" =~ ^[0-9]+$ ]] || { printf 'Cannot determine project number.\n' >&2; exit 1; }

if ! exists "$tmp/bucket.json" gcloud storage buckets describe "gs://$BUCKET" --raw --project="$PROJECT" --account="$ACCOUNT"; then
  gcloud storage buckets create "gs://$BUCKET" --project="$PROJECT" --account="$ACCOUNT" \
    --location=us-central1 --uniform-bucket-level-access --public-access-prevention
  gcloud storage buckets describe "gs://$BUCKET" --raw --project="$PROJECT" --account="$ACCOUNT" --format=json > "$tmp/bucket.json"
fi
python3 - "$tmp/bucket.json" "$number" <<'PY'
import json, sys
with open(sys.argv[1], encoding='utf-8') as f: b=json.load(f)
iam=b.get('iamConfiguration') or {}
if (str(b.get('projectNumber')) != sys.argv[2] or
    (iam.get('uniformBucketLevelAccess') or {}).get('enabled') is not True or
    iam.get('publicAccessPrevention') != 'enforced'):
    raise SystemExit('Existing bucket has the wrong project, uniform access, or public access prevention; stop.')
PY
if ! python3 - "$tmp/bucket.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding='utf-8') as f: bucket=json.load(f)
sys.exit(0 if (bucket.get('versioning') or {}).get('enabled') is True else 1)
PY
then
  gcloud storage buckets update "gs://$BUCKET" --project="$PROJECT" --account="$ACCOUNT" --versioning
fi
gcloud storage buckets describe "gs://$BUCKET" --raw --project="$PROJECT" --account="$ACCOUNT" --format=json > "$tmp/bucket.json"
python3 - "$tmp/bucket.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding='utf-8') as f: bucket=json.load(f)
if (bucket.get('versioning') or {}).get('enabled') is not True:
    raise SystemExit('Bucket versioning was not enabled; stop.')
PY

for id in stoop-dns-plan stoop-dns-apply; do
  email="$id@$PROJECT.iam.gserviceaccount.com"
  if ! exists "$tmp/account.json" gcloud iam service-accounts describe "$email" --project="$PROJECT" --account="$ACCOUNT"; then
    gcloud iam service-accounts create "$id" --project="$PROJECT" --account="$ACCOUNT" --display-name="$id"
    gcloud iam service-accounts describe "$email" --project="$PROJECT" --account="$ACCOUNT" --format=json > "$tmp/account.json"
  fi
  python3 - "$tmp/account.json" "$email" "$PROJECT" <<'PY'
import json, sys
with open(sys.argv[1], encoding='utf-8') as f: a=json.load(f)
if a.get('email') != sys.argv[2] or a.get('projectId') != sys.argv[3] or a.get('disabled') is True:
    raise SystemExit('Existing service account differs from the required identity.')
PY
  if ! exists "$tmp/pool.json" gcloud iam workload-identity-pools describe "$id" --project="$PROJECT" --account="$ACCOUNT" --location=global; then
    gcloud iam workload-identity-pools create "$id" --project="$PROJECT" --account="$ACCOUNT" --location=global --display-name="$id"
    gcloud iam workload-identity-pools describe "$id" --project="$PROJECT" --account="$ACCOUNT" --location=global --format=json > "$tmp/pool.json"
  fi
  python3 - "$tmp/pool.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding='utf-8') as f: pool=json.load(f)
if pool.get('state') != 'ACTIVE' or pool.get('disabled') is True:
    raise SystemExit('Existing workload identity pool is not active.')
PY
done

common="assertion.repository == '$REPO' && assertion.repository_id == '1461965814' && assertion.repository_owner_id == '43164' && assertion.ref == 'refs/heads/main' && assertion.workflow_ref == '$WORKFLOW' && assertion.event_name == 'push'"
for id in plan apply; do
  condition="$common"
  if [[ "$id" == apply ]]; then condition="$condition && assertion.environment == 'stoop-dns-production'"; fi
  pool="stoop-dns-$id"
  if ! exists "$tmp/provider.json" gcloud iam workload-identity-pools providers describe github \
      --project="$PROJECT" --account="$ACCOUNT" --location=global --workload-identity-pool="$pool"; then
    gcloud iam workload-identity-pools providers create-oidc github \
      --project="$PROJECT" --account="$ACCOUNT" --location=global --workload-identity-pool="$pool" \
      --issuer-uri='https://token.actions.githubusercontent.com' \
      --attribute-mapping='google.subject=assertion.sub,attribute.repository=assertion.repository' \
      --attribute-condition="$condition"
    gcloud iam workload-identity-pools providers describe github --project="$PROJECT" --account="$ACCOUNT" \
      --location=global --workload-identity-pool="$pool" --format=json > "$tmp/provider.json"
  fi
  python3 - "$tmp/provider.json" "$condition" <<'PY'
import json, sys
with open(sys.argv[1], encoding='utf-8') as f: p=json.load(f)
if (p.get('attributeCondition') != sys.argv[2] or p.get('attributeMapping') !=
    {'google.subject': 'assertion.sub', 'attribute.repository': 'assertion.repository'} or
    (p.get('oidc') or {}).get('issuerUri') != 'https://token.actions.githubusercontent.com' or
    p.get('disabled') is True or p.get('state') != 'ACTIVE'):
    raise SystemExit('Existing WIF provider differs from the required trust; stop.')
PY
  email="$pool@$PROJECT.iam.gserviceaccount.com"
  member="principalSet://iam.googleapis.com/projects/$number/locations/global/workloadIdentityPools/$pool/attribute.repository/$REPO"
  gcloud iam service-accounts get-iam-policy "$email" --project="$PROJECT" --account="$ACCOUNT" --format=json > "$tmp/account-policy.json"
  if has_binding "$tmp/account-policy.json" roles/iam.workloadIdentityUser "$member"; then
    :
  else
    status=$?
    [[ "$status" == 3 ]] || exit "$status"
    gcloud iam service-accounts add-iam-policy-binding "$email" --project="$PROJECT" --account="$ACCOUNT" \
      --role=roles/iam.workloadIdentityUser --member="$member" --condition=None
  fi
  gcloud iam service-accounts get-iam-policy "$email" --project="$PROJECT" --account="$ACCOUNT" --format=json > "$tmp/account-policy.json"
  has_binding "$tmp/account-policy.json" roles/iam.workloadIdentityUser "$member" || {
    printf 'Service account binding readback failed.\n' >&2
    exit 1
  }
done

permissions='dns.managedZones.get,dns.resourceRecordSets.get,dns.resourceRecordSets.list,dns.resourceRecordSets.create,dns.resourceRecordSets.update,dns.resourceRecordSets.delete,dns.changes.create,dns.changes.get,dns.changes.list'
if ! exists "$tmp/role.json" gcloud iam roles describe stoopDnsRecordWriter --project="$PROJECT" --account="$ACCOUNT"; then
  gcloud iam roles create stoopDnsRecordWriter --project="$PROJECT" --account="$ACCOUNT" \
    --title='stoop DNS record writer' --stage=GA --permissions="$permissions"
  gcloud iam roles describe stoopDnsRecordWriter --project="$PROJECT" --account="$ACCOUNT" --format=json > "$tmp/role.json"
fi
python3 - "$tmp/role.json" "$permissions" <<'PY'
import json, sys
with open(sys.argv[1], encoding='utf-8') as f: role=json.load(f)
if role.get('stage') != 'GA' or set(role.get('includedPermissions', [])) != set(sys.argv[2].split(',')):
    raise SystemExit('Existing DNS record writer role differs from the required permissions.')
PY

bash "$ROOT/ensure-zone-iam.sh"
for id in plan apply; do
  role=roles/storage.objectViewer
  if [[ "$id" == apply ]]; then role=roles/storage.objectAdmin; fi
  member="serviceAccount:stoop-dns-$id@$PROJECT.iam.gserviceaccount.com"
  gcloud storage buckets get-iam-policy "gs://$BUCKET" --project="$PROJECT" --account="$ACCOUNT" --format=json > "$tmp/bucket-policy.json"
  if has_binding "$tmp/bucket-policy.json" "$role" "$member"; then
    :
  else
    status=$?
    [[ "$status" == 3 ]] || exit "$status"
    gcloud storage buckets add-iam-policy-binding "gs://$BUCKET" --project="$PROJECT" --account="$ACCOUNT" \
      --member="$member" --role="$role" --condition=None
  fi
  gcloud storage buckets get-iam-policy "gs://$BUCKET" --project="$PROJECT" --account="$ACCOUNT" --format=json > "$tmp/bucket-policy.json"
  has_binding "$tmp/bucket-policy.json" "$role" "$member" || {
    printf 'Bucket binding readback failed.\n' >&2
    exit 1
  }
done

if gh variable get DNS_GCP_PROJECT_NUMBER --repo "$REPO" > "$tmp/github-variable" 2> "$tmp/error"; then
  [[ "$(<"$tmp/github-variable")" == "$number" ]] || { printf 'Existing GitHub project number differs; stop.\n' >&2; exit 1; }
elif python3 - "$tmp/error" <<'PY'
from pathlib import Path
import re, sys
s=Path(sys.argv[1]).read_text().lower()
sys.exit(0 if re.search(r'not found|not_found|\b404\b', s) else 1)
PY
then
  gh variable set DNS_GCP_PROJECT_NUMBER --repo "$REPO" --body "$number"
else
  printf 'Cannot read GitHub variable; stop.\n' >&2
  exit 1
fi

printf '\nFinal bootstrap readback:\n'
gcloud dns managed-zones get-iam-policy "$ZONE" --project="$PROJECT" --account="$ACCOUNT" --format=json
gcloud storage buckets describe "gs://$BUCKET" --raw --project="$PROJECT" --account="$ACCOUNT" --format=json
gcloud storage buckets get-iam-policy "gs://$BUCKET" --project="$PROJECT" --account="$ACCOUNT" --format=json
gcloud iam roles describe stoopDnsRecordWriter --project="$PROJECT" --account="$ACCOUNT" --format=json
for id in plan apply; do
  email="stoop-dns-$id@$PROJECT.iam.gserviceaccount.com"
  gcloud iam service-accounts describe "$email" --project="$PROJECT" --account="$ACCOUNT" --format=json
  gcloud iam service-accounts get-iam-policy "$email" --project="$PROJECT" --account="$ACCOUNT" --format=json
  gcloud iam workload-identity-pools describe "stoop-dns-$id" --project="$PROJECT" --account="$ACCOUNT" --location=global --format=json
  gcloud iam workload-identity-pools providers describe github --project="$PROJECT" --account="$ACCOUNT" --location=global --workload-identity-pool="stoop-dns-$id" --format=json
done
gh variable get DNS_GCP_PROJECT_NUMBER --repo "$REPO"
printf 'Configure the protected GitHub environment separately before merging.\n'

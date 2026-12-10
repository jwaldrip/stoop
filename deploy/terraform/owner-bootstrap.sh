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

# A resource this script just created may not be readable for some seconds (a new service
# account answered NOT_FOUND to the read that followed its creation). Retry the read for about a
# minute, then stop. A failed read is never treated as absence here.
read_created() {
  local output=$1 attempt
  shift
  for attempt in 1 2 3 4 5 6 7 8 9 10 11 12; do
    if "$@" --format=json > "$output" 2> "$tmp/error"; then return 0; fi
    sleep "${STOOP_DNS_BOOTSTRAP_RETRY_SECONDS:-5}"
  done
  printf 'A resource created by this run is still not readable; stop and run again later:\n' >&2
  python3 - "$tmp/error" <<'PY'
from pathlib import Path
import sys
sys.stderr.write(Path(sys.argv[1]).read_text())
PY
  exit 1
}

# Exit 0: the exact unconditional binding exists. Exit 3: it is absent. Exit 4: a conditional
# binding already grants this role to this member, so an unconditional grant would broaden it.
binding_state() {
  python3 - "$1" "$2" "$3" <<'PY'
import json, sys
with open(sys.argv[1], encoding='utf-8') as f: policy=json.load(f)
bindings=policy.get('bindings', [])
if not isinstance(bindings, list) or any(not isinstance(b, dict) or not isinstance(b.get('members'), list) for b in bindings):
    raise SystemExit('Malformed IAM bindings; stop.')
matches=[b for b in bindings if b.get('role') == sys.argv[2] and sys.argv[3] in b['members']]
if any(b.get('condition') for b in matches):
    print('A conditional binding already grants this role; refusing to broaden it.', file=sys.stderr)
    sys.exit(4)
sys.exit(0 if matches else 3)
PY
}

# A dedicated service account carries only its own unconditional workload identity binding.
# Any other binding stops the script before it grants or changes access.
account_policy_guard() {
  python3 - "$1" "$2" <<'PY'
import json, sys
with open(sys.argv[1], encoding='utf-8') as f: policy=json.load(f)
bindings=policy.get('bindings', [])
if not isinstance(bindings, list) or any(not isinstance(b, dict) or not isinstance(b.get('members'), list) for b in bindings):
    raise SystemExit('Malformed account IAM bindings; stop.')
for b in bindings:
    if b.get('condition'):
        raise SystemExit(f"Dedicated account has a conditional {b.get('role')} binding; stop.")
    for member in b['members']:
        if (b.get('role'), member) != ('roles/iam.workloadIdentityUser', sys.argv[2]):
            raise SystemExit(f"Dedicated account has an unexpected binding: {b.get('role')} for {member}; stop.")
PY
}

# Only the pinned github provider may exist in a dedicated pool. An empty pool is allowed: an
# interrupted run leaves one behind, and the pinned provider is then created.
pool_providers_guard() {
  local pool=$1
  read_created "$tmp/providers-$pool.json" gcloud iam workload-identity-pools providers list --project="$PROJECT" --account="$ACCOUNT" \
    --location=global --workload-identity-pool="$pool"
  python3 - "$tmp/providers-$pool.json" "$pool" <<'PY'
import json, sys
with open(sys.argv[1], encoding='utf-8') as f: providers=json.load(f)
if not isinstance(providers, list): raise SystemExit('Provider list is malformed; stop.')
for provider in providers:
    name=provider.get('name') if isinstance(provider, dict) else None
    if not isinstance(name, str) or name.rsplit('/', 1)[-1] != 'github':
        raise SystemExit(f'Pool {sys.argv[2]} holds a provider other than github; stop.')
PY
}

number=$(gcloud projects describe "$PROJECT" --account="$ACCOUNT" --format='value(projectNumber)')
[[ "$number" =~ ^[0-9]+$ ]] || { printf 'Cannot determine project number.\n' >&2; exit 1; }

# Read-only preflight, before any write: a pool may hold no provider (an interrupted run) or only
# the pinned github provider. Any other provider stops the script.
for pool in stoop-dns-plan stoop-dns-apply; do
  if exists "$tmp/pool-preflight.json" gcloud iam workload-identity-pools describe "$pool" \
      --project="$PROJECT" --account="$ACCOUNT" --location=global; then
    pool_providers_guard "$pool"
  fi
done

if ! exists "$tmp/bucket.json" gcloud storage buckets describe "gs://$BUCKET" --raw --project="$PROJECT" --account="$ACCOUNT"; then
  gcloud storage buckets create "gs://$BUCKET" --project="$PROJECT" --account="$ACCOUNT" \
    --location=us-central1 --uniform-bucket-level-access --public-access-prevention
  read_created "$tmp/bucket.json" gcloud storage buckets describe "gs://$BUCKET" --raw --project="$PROJECT" --account="$ACCOUNT"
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
# Adopt the bucket only when it is marked as the DNS state bucket, or when it is empty and
# unmarked (an interrupted create). Every object must sit under dns/.
gcloud storage ls --recursive "gs://$BUCKET" --project="$PROJECT" --account="$ACCOUNT" > "$tmp/objects.txt"
mark_status=0
python3 - "$tmp/bucket.json" "$tmp/objects.txt" "$BUCKET" <<'PY' || mark_status=$?
import json, sys
with open(sys.argv[1], encoding='utf-8') as f: labels=json.load(f).get('labels') or {}
bucket=sys.argv[3]
objects=[]
with open(sys.argv[2], encoding='utf-8') as f:
    for line in f:
        line=line.strip()
        # A listing may name the bucket itself or print a prefix header; neither is an object.
        if line and line != f'gs://{bucket}/' and not line.endswith(':'):
            objects.append(line)
if any(not o.startswith(f'gs://{bucket}/dns/') for o in objects):
    raise SystemExit('Bucket holds objects outside the DNS state namespace; stop.')
if labels.get('purpose') == 'stoop-dns-tfstate':
    raise SystemExit(0)
if 'purpose' in labels:
    raise SystemExit('Bucket is marked for another purpose; stop.')
if objects:
    raise SystemExit('Bucket is not marked as the DNS state bucket and is not empty; stop.')
raise SystemExit(3)
PY
case "$mark_status" in
  0) ;;
  3)
    gcloud storage buckets update "gs://$BUCKET" --project="$PROJECT" --account="$ACCOUNT" --update-labels=purpose=stoop-dns-tfstate
    gcloud storage buckets describe "gs://$BUCKET" --raw --project="$PROJECT" --account="$ACCOUNT" --format=json > "$tmp/bucket.json" ;;
  *) exit "$mark_status" ;;
esac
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
if (bucket.get('labels') or {}).get('purpose') != 'stoop-dns-tfstate':
    raise SystemExit('Bucket purpose label was not set; stop.')
PY

for id in stoop-dns-plan stoop-dns-apply; do
  email="$id@$PROJECT.iam.gserviceaccount.com"
  if ! exists "$tmp/account.json" gcloud iam service-accounts describe "$email" --project="$PROJECT" --account="$ACCOUNT"; then
    gcloud iam service-accounts create "$id" --project="$PROJECT" --account="$ACCOUNT" --display-name="$id"
    read_created "$tmp/account.json" gcloud iam service-accounts describe "$email" --project="$PROJECT" --account="$ACCOUNT"
  fi
  python3 - "$tmp/account.json" "$email" "$PROJECT" <<'PY'
import json, sys
with open(sys.argv[1], encoding='utf-8') as f: a=json.load(f)
if a.get('email') != sys.argv[2] or a.get('projectId') != sys.argv[3] or a.get('disabled') is True:
    raise SystemExit('Existing service account differs from the required identity.')
PY
  if ! exists "$tmp/pool.json" gcloud iam workload-identity-pools describe "$id" --project="$PROJECT" --account="$ACCOUNT" --location=global; then
    gcloud iam workload-identity-pools create "$id" --project="$PROJECT" --account="$ACCOUNT" --location=global --display-name="$id"
    read_created "$tmp/pool.json" gcloud iam workload-identity-pools describe "$id" --project="$PROJECT" --account="$ACCOUNT" --location=global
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
    read_created "$tmp/provider.json" gcloud iam workload-identity-pools providers describe github --project="$PROJECT" --account="$ACCOUNT" \
      --location=global --workload-identity-pool="$pool"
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
  read_created "$tmp/account-policy.json" gcloud iam service-accounts get-iam-policy "$email" --project="$PROJECT" --account="$ACCOUNT"
  account_policy_guard "$tmp/account-policy.json" "$member"
  pool_providers_guard "$pool"
  binding_status=0
  binding_state "$tmp/account-policy.json" roles/iam.workloadIdentityUser "$member" || binding_status=$?
  case "$binding_status" in
    0) ;;
    3)
      gcloud iam service-accounts add-iam-policy-binding "$email" --project="$PROJECT" --account="$ACCOUNT" \
        --role=roles/iam.workloadIdentityUser --member="$member" --condition=None ;;
    *) exit "$binding_status" ;;
  esac
  gcloud iam service-accounts get-iam-policy "$email" --project="$PROJECT" --account="$ACCOUNT" --format=json > "$tmp/account-policy.json"
  account_policy_guard "$tmp/account-policy.json" "$member"
  binding_state "$tmp/account-policy.json" roles/iam.workloadIdentityUser "$member" || {
    printf 'Service account binding readback failed.\n' >&2
    exit 1
  }
done

permissions='dns.managedZones.get,dns.resourceRecordSets.get,dns.resourceRecordSets.list,dns.resourceRecordSets.create,dns.resourceRecordSets.update,dns.resourceRecordSets.delete,dns.changes.create,dns.changes.get,dns.changes.list'
if ! exists "$tmp/role.json" gcloud iam roles describe stoopDnsRecordWriter --project="$PROJECT" --account="$ACCOUNT"; then
  gcloud iam roles create stoopDnsRecordWriter --project="$PROJECT" --account="$ACCOUNT" \
    --title='stoop DNS record writer' --stage=GA --permissions="$permissions"
  read_created "$tmp/role.json" gcloud iam roles describe stoopDnsRecordWriter --project="$PROJECT" --account="$ACCOUNT"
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
  binding_status=0
  binding_state "$tmp/bucket-policy.json" "$role" "$member" || binding_status=$?
  case "$binding_status" in
    0) ;;
    3)
      gcloud storage buckets add-iam-policy-binding "gs://$BUCKET" --project="$PROJECT" --account="$ACCOUNT" \
        --member="$member" --role="$role" --condition=None ;;
    *) exit "$binding_status" ;;
  esac
  gcloud storage buckets get-iam-policy "gs://$BUCKET" --project="$PROJECT" --account="$ACCOUNT" --format=json > "$tmp/bucket-policy.json"
  binding_state "$tmp/bucket-policy.json" "$role" "$member" || {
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

#!/usr/bin/env bash
# One-time owner bootstrap. Never run from this repository's CI.
set -euo pipefail
ACCOUNT=jason@waldrip.net
PROJECT=waldrip-net
BUCKET=waldrip-net-terraform-state
ZONE=stoop-build
REPO=jwaldrip/stoop
WORKFLOW="$REPO/.github/workflows/terraform-dns.yml@refs/heads/main"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/stoop-dns-owner.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
umask 077

number=$(gcloud projects describe "$PROJECT" --account="$ACCOUNT" --format='value(projectNumber)')
[[ "$number" =~ ^[0-9]+$ ]] || { printf 'Cannot determine project number.\n' >&2; exit 1; }
ubla=$(gcloud storage buckets describe "gs://$BUCKET" --account="$ACCOUNT" --project="$PROJECT" --format='value(uniform_bucket_level_access)')
[[ "$ubla" == True || "$ubla" == true ]] || { printf 'Bucket uniform access is not enabled; stop and review, do not change the bucket here.\n' >&2; exit 1; }
gcloud dns managed-zones get-iam-policy "$ZONE" --account="$ACCOUNT" --project="$PROJECT" --format=json > "$tmp/zone.json"
python3 - "$tmp/zone.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    policy = json.load(f)
if not policy.get("etag") or policy.get("bindings", []):
    raise SystemExit("Zone IAM is no longer empty. Stop and review the existing policy before bootstrapping.")
PY

for id in stoop-dns-plan stoop-dns-apply; do
  gcloud iam service-accounts create "$id" --project="$PROJECT" --account="$ACCOUNT" --display-name="$id"
  gcloud iam workload-identity-pools create "$id" --project="$PROJECT" --account="$ACCOUNT" --location=global --display-name="$id"
done

common="assertion.repository == '$REPO' && assertion.repository_id == '1461965814' && assertion.repository_owner_id == '43164' && assertion.ref == 'refs/heads/main' && assertion.workflow_ref == '$WORKFLOW'"
for id in plan apply; do
  condition="$common && (assertion.event_name == 'pull_request_target' || assertion.event_name == 'push')"
  if [[ "$id" == apply ]]; then
    condition="$common && assertion.event_name == 'push' && assertion.environment == 'stoop-dns-production'"
  fi
  gcloud iam workload-identity-pools providers create-oidc github \
    --project="$PROJECT" --account="$ACCOUNT" --location=global --workload-identity-pool="stoop-dns-$id" \
    --issuer-uri='https://token.actions.githubusercontent.com' \
    --attribute-mapping='google.subject=assertion.sub,attribute.repository=assertion.repository' \
    --attribute-condition="$condition"
  gcloud iam service-accounts add-iam-policy-binding "stoop-dns-$id@$PROJECT.iam.gserviceaccount.com" \
    --project="$PROJECT" --account="$ACCOUNT" --role=roles/iam.workloadIdentityUser \
    --member="principalSet://iam.googleapis.com/projects/$number/locations/global/workloadIdentityPools/stoop-dns-$id/attribute.repository/$REPO"
done

# These roles grant record changes, not zone deletion, zone IAM, or other zones.
gcloud iam roles create stoopDnsRecordWriter --project="$PROJECT" --account="$ACCOUNT" \
  --title='stoop DNS record writer' --stage=GA \
  --permissions='dns.managedZones.get,dns.resourceRecordSets.get,dns.resourceRecordSets.list,dns.resourceRecordSets.create,dns.resourceRecordSets.update,dns.resourceRecordSets.delete,dns.changes.create,dns.changes.get,dns.changes.list'
# Terraform's GCS backend lists workspaces. Cloud Storage evaluates list at bucket scope.
gcloud iam roles create stoopDnsStateList --project="$PROJECT" --account="$ACCOUNT" \
  --title='stoop Terraform state listing' --stage=GA --permissions='storage.buckets.get,storage.objects.list'

python3 - "$tmp/zone.json" "$PROJECT" <<'PY'
import json, sys
path, project = sys.argv[1:]
with open(path, encoding="utf-8") as f:
    policy = json.load(f)
policy["bindings"] = [
    {"role": "roles/dns.reader", "members": [
        f"serviceAccount:stoop-dns-plan@{project}.iam.gserviceaccount.com",
        f"serviceAccount:stoop-dns-apply@{project}.iam.gserviceaccount.com"]},
    {"role": f"projects/{project}/roles/stoopDnsRecordWriter", "members": [
        f"serviceAccount:stoop-dns-apply@{project}.iam.gserviceaccount.com"]},
]
with open(path, "w", encoding="utf-8") as f:
    json.dump(policy, f)
PY
# The original etag makes this fail if another actor changed the zone policy.
gcloud dns managed-zones set-iam-policy "$ZONE" --policy-file="$tmp/zone.json" --project="$PROJECT" --account="$ACCOUNT"
condition="expression=resource.name.startsWith('projects/_/buckets/$BUCKET/objects/stoop/'),title=stoop_dns_state_objects"
gcloud storage buckets add-iam-policy-binding "gs://$BUCKET" --project="$PROJECT" --account="$ACCOUNT" \
  --member="serviceAccount:stoop-dns-plan@$PROJECT.iam.gserviceaccount.com" --role=roles/storage.objectViewer --condition="$condition"
gcloud storage buckets add-iam-policy-binding "gs://$BUCKET" --project="$PROJECT" --account="$ACCOUNT" \
  --member="serviceAccount:stoop-dns-apply@$PROJECT.iam.gserviceaccount.com" --role=roles/storage.objectAdmin --condition="$condition"
gcloud storage buckets add-iam-policy-binding "gs://$BUCKET" --project="$PROJECT" --account="$ACCOUNT" \
  --member="serviceAccount:stoop-dns-apply@$PROJECT.iam.gserviceaccount.com" --role="projects/$PROJECT/roles/stoopDnsStateList"
gh variable set DNS_GCP_PROJECT_NUMBER --repo "$REPO" --body "$number"
printf 'Bootstrap complete. Configure the protected GitHub environment before merging.\n'

#!/usr/bin/env bash
set +x
set -euo pipefail
if [[ $# != 1 || ! $1 =~ ^(bootstrap|runtime)$ ]]; then
  echo 'usage: plan-readonly.sh {bootstrap|runtime}' >&2
  exit 2
fi
root=$1
collector/scripts/validate-ci-context.sh
umask 077
for key in "${!TF_LOG@}"; do unset "$key"; done
dir=$(mktemp -d "${RUNNER_TEMP:-/tmp}/stoop-plan.XXXXXXXX")
trap 'rm -rf -- "$dir"' EXIT
mkdir -p "$dir/collector/terraform" "$dir/collector/internal/store/firestore"
cp -R collector/terraform/bootstrap collector/terraform/runtime collector/terraform/contract collector/terraform/passes collector/terraform/reports "$dir/collector/terraform/"
cp collector/internal/store/firestore/indexes.json "$dir/collector/internal/store/firestore/indexes.json"
module="$dir/collector/terraform/$root"
# The GCS backend initializes absent state by writing it, even with plan -lock=false.
# Use a private local backend and read the exact state object without creating a lock.
python3 - "$module/terraform.tf" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
text = path.read_text()
old = 'backend "gcs" {}'
if text.count(old) != 1:
    raise SystemExit('unexpected backend declaration')
path.write_text(text.replace(old, 'backend "local" {}'))
PY
log="$dir/terraform.log"
gcloud storage buckets describe "gs://$METRICS_TF_STATE_BUCKET" --format=json > "$dir/bucket.json" 2> "$log" || {
  echo 'State bucket is unavailable; refusing to treat an error as an empty state.' >&2
  exit 1
}
token=$(gcloud auth print-access-token 2> "$log")
[[ -n "$token" ]] || { echo 'Could not obtain read-only access token.' >&2; exit 1; }
state="$module/terraform.tfstate"
url="https://storage.googleapis.com/storage/v1/b/$METRICS_TF_STATE_BUCKET/o/collector%2F$root%2Fdefault.tfstate?alt=media"
status=$(curl --silent --show-error --config <(printf 'header = "Authorization: Bearer %s"\n' "$token") --output "$state" --write-out '%{http_code}' "$url" 2> "$log") || {
  unset token
  echo 'State read failed.' >&2
  exit 1
}
unset token
case "$status" in
  200) ;;
  404) rm -f "$state" ;;
  *) echo "State read returned HTTP $status; refusing to plan." >&2; exit 1 ;;
esac
terraform -chdir="$module" init -input=false -no-color -lockfile=readonly > "$log" 2>&1 || {
  echo 'Read-only Terraform initialization failed.' >&2; exit 1;
}
args=(-var="project_id=$METRICS_GCP_PROJECT")
if [[ $root == runtime ]]; then
  [[ ${STOOP_PASSES_PROVISIONED:-false} == true || ${STOOP_PASSES_PROVISIONED:-false} == false ]] || { echo 'Invalid passes provisioning switch.' >&2; exit 1; }
  [[ ${STOOP_PASSES_ENABLED:-false} == true || ${STOOP_PASSES_ENABLED:-false} == false ]] || { echo 'Invalid passes activation switch.' >&2; exit 1; }
  [[ ${TF_VAR_reports_provisioned:-false} == true || ${TF_VAR_reports_provisioned:-false} == false ]] || { echo 'Invalid reports provisioning switch.' >&2; exit 1; }
  if [[ ${TF_VAR_reports_provisioned:-false} == false ]]; then
    export TF_VAR_reports_owners=""
  fi
  # Terraform records environment inputs as strings in the plan JSON.
  printf '{"passes_provisioned": %s, "passes_enabled": %s, "reports_provisioned": %s}\n' \
    "${STOOP_PASSES_PROVISIONED:-false}" "${STOOP_PASSES_ENABLED:-false}" "${TF_VAR_reports_provisioned:-false}" > "$dir/provisioning.tfvars.json"
  # No image has been pushed yet. This sentinel is never deployed.
  args+=(-var="image=us-central1-docker.pkg.dev/$METRICS_GCP_PROJECT/collector/stoop-metrics@sha256:0000000000000000000000000000000000000000000000000000000000000000" -var="commit_sha=$GITHUB_SHA"
         -var="project_number=$METRICS_GCP_PROJECT_NUMBER" -var-file="$dir/provisioning.tfvars.json")
fi
terraform -chdir="$module" plan -json -input=false -no-color -lock=false "${args[@]}" -out="$dir/plan.tfplan" > "$log" 2>&1 || {
  echo 'Read-only Terraform plan failed; no state or plan was published.' >&2
  python3 collector/terraform/plan-report.py diagnostics "$log" >&2
  exit 1
}
terraform -chdir="$module" show -json "$dir/plan.tfplan" > "$dir/plan.json" 2> "$log" || {
  python3 collector/terraform/plan-report.py show-error "$log" >&2; exit 1;
}
python3 collector/terraform/check-plan.py "$root" "$dir/plan.json" > "$dir/summary.txt"
python3 collector/terraform/plan-report.py changes "$dir/plan.json" >> "$GITHUB_STEP_SUMMARY"
cat "$dir/summary.txt" | tee -a "$GITHUB_STEP_SUMMARY"
actions=$(grep -E '^actions: create=[0-9]+, update=[0-9]+, replace=[0-9]+, delete=[0-9]+, no-op=[0-9]+$' "$dir/summary.txt")
 if [[ $root == runtime ]]; then
  activation=$(grep '^reports_active' "$dir/summary.txt") || { echo 'Missing reports activation state.' >&2; exit 1; }
  case "$activation" in
    reports_active=true) collector/scripts/check-domain-ready.sh "$METRICS_GCP_PROJECT" reports ;;
    reports_active=false) ;;
    *) echo 'Invalid or duplicate reports activation state.' >&2; exit 1 ;;
  esac
  printf '%s\n' "$activation" >> "$GITHUB_OUTPUT"
  echo 'Runtime preview uses a sentinel image digest; the protected deploy builds the image and regenerates its plan.' >> "$GITHUB_STEP_SUMMARY"
fi
printf 'actions=%s\n' "$actions" >> "$GITHUB_OUTPUT"

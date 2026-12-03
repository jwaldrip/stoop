#!/usr/bin/env bash
set +x
set -euo pipefail
if [[ $# != 5 || ! $1 =~ ^(preflight|gcp)$ || ! $2 =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ || ! $3 =~ ^[0-9]+$ || ! $4 =~ ^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$ || $4 == *..* || ! $5 =~ ^[0-9a-f]{64}$ ]]; then
  echo 'usage: verify-cloud-trust.sh {preflight|gcp} PROJECT_ID PROJECT_NUMBER STATE_BUCKET OWNER_SHA256' >&2
  exit 2
fi
mode=$1 project=$2 number=$3 bucket=$4 owner_sha256=$5
script_dir=$(cd -- "${0%/*}" && pwd -P)
checker=$script_dir/../terraform/check-trust.py
pool_resource="projects/$number/locations/global/workloadIdentityPools/stoop-github"
role_resource="projects/$project/roles/stoopMetricsProofReader"
secret_resource="projects/$number/secrets/stoop-metrics-pkey"
umask 077
dir=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/stoop-trust.XXXXXXXX")
trap 'rm -rf -- "$dir"' EXIT

# Cloud errors may include principals. Keep the raw responses private on both
# owner and CI paths and never log command arguments containing identities.
capture() {
  local file=$1
  shift
  if ! "$@" > "$file" 2>"$dir/error"; then
    echo 'Cloud trust evidence could not be read.' >&2
    return 1
  fi
}
valid() {
  if ! jq -e "$@" >/dev/null 2>"$dir/error"; then
    echo 'Cloud trust evidence is malformed or incomplete.' >&2
    return 1
  fi
}

capture "$dir/project.json" gcloud projects describe "$project" --format=json
valid --arg project "$project" --arg number "$number" '.projectId == $project and (.projectNumber | tostring) == $number' "$dir/project.json"
capture "$dir/project-policy.json" gcloud projects get-iam-policy "$project" --format=json
capture "$dir/ancestors.json" gcloud projects get-ancestors-iam-policy "$project" --format=json
capture "$dir/key-creation-policy.json" gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project="$project" --effective --format=json
capture "$dir/key-upload-policy.json" gcloud org-policies describe constraints/iam.disableServiceAccountKeyUpload --project="$project" --effective --format=json

# The installed gcloud list command drops nextPageToken. Fetch every raw page
# ourselves; otherwise a truncated listing could falsely prove policy absence.
valid 'type == "array" and all(.[]; (.type == "project" or .type == "folder" or .type == "organization") and (.id | type) == "string" and (.id | test("^[A-Za-z0-9-]+$")))' "$dir/ancestors.json"
jq -r '.[] | [.type, .id] | @tsv' "$dir/ancestors.json" > "$dir/scopes"
token=$(gcloud auth print-access-token 2>"$dir/error") || { echo 'Cannot obtain a token for policy inventory.' >&2; exit 1; }
[[ -n $token ]] || { echo 'Cannot obtain a token for policy inventory.' >&2; exit 1; }
: > "$dir/source-objects"
while IFS=$'\t' read -r scope id; do
  case "$scope" in
    project) parent="projects/$id" ;;
    folder) parent="folders/$id" ;;
    organization) parent="organizations/$id" ;;
    *) echo 'Unknown policy scope.' >&2; exit 1 ;;
  esac
  : > "$dir/pages"
  : > "$dir/page-tokens"
  page=''
  while :; do
    if ! curl --silent --show-error --fail --get \
      --config <(printf 'header = "Authorization: Bearer %s"\n' "$token") \
      --data-urlencode 'pageSize=100' --data-urlencode "pageToken=$page" \
      --output "$dir/page.json" "https://orgpolicy.googleapis.com/v2/$parent/policies" 2>"$dir/error"; then
      echo 'Organization policy inventory could not be read.' >&2; exit 1
    fi
    valid 'type == "object" and ((.policies // []) | type == "array") and ((.nextPageToken // "") | type == "string")' "$dir/page.json"
    jq -c . "$dir/page.json" >> "$dir/pages"
    page=$(jq -r '.nextPageToken // ""' "$dir/page.json")
    [[ -n $page ]] || break
    if grep -Fxq -- "$page" "$dir/page-tokens"; then echo 'Repeated organization policy page token.' >&2; exit 1; fi
    printf '%s\n' "$page" >> "$dir/page-tokens"
  done
  jq -s '[.[] | .policies[]?]' "$dir/pages" > "$dir/inventory.json"
  jq -cn --arg type "$scope" --arg id "$id" --slurpfile policies "$dir/inventory.json" \
    '{type:$type,id:$id,policies:$policies[0]}' >> "$dir/source-objects"
done < "$dir/scopes"
unset token
jq -s . "$dir/source-objects" > "$dir/key-policy-sources.json"
capture "$dir/bucket-policy.json" gcloud storage buckets get-iam-policy "gs://$bucket" --format=json
capture "$dir/accounts.json" gcloud iam service-accounts list --project="$project" --format=json
valid 'type == "array" and all(.[]; (.email | type) == "string") and ([.[].email] | length == (unique | length))' "$dir/accounts.json"

args=("$mode" --project-id "$project" --project-number "$number" --owner-sha256 "$owner_sha256"
  --project-policy "$dir/project-policy.json" --ancestors "$dir/ancestors.json"
  --service-accounts-list "$dir/accounts.json" --bucket "$bucket" --bucket-policy "$dir/bucket-policy.json")
args+=(--key-creation-policy "$dir/key-creation-policy.json" --key-upload-policy "$dir/key-upload-policy.json" --key-policy-sources "$dir/key-policy-sources.json")
index=0
while IFS= read -r email; do
  [[ $email =~ ^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+$ ]] || { echo 'Invalid service account inventory.' >&2; exit 1; }
  capture "$dir/account-$index.json" gcloud iam service-accounts get-iam-policy "$email" --project="$project" --format=json
  capture "$dir/keys-$index.json" gcloud iam service-accounts keys list --iam-account="$email" --project="$project" --managed-by=user --format=json
  args+=(--account-policy "$email=$dir/account-$index.json" --keys "$email=$dir/keys-$index.json")
  index=$((index + 1))
done < <(jq -r '.[].email' "$dir/accounts.json")

if [[ $mode == preflight ]]; then
  capture "$dir/roles.json" gcloud iam roles list --project="$project" --show-deleted --format=json
  valid 'type == "array" and all(.[]; (.name | type) == "string") and ([.[].name] | length == (unique | length))' "$dir/roles.json"
  args+=(--roles-list "$dir/roles.json")
  if jq -e --arg role "$role_resource" --arg alt "projects/$number/roles/stoopMetricsProofReader" 'any(.[]; .name == $role or .name == $alt)' "$dir/roles.json" >/dev/null; then
    capture "$dir/proof-role.json" gcloud iam roles describe stoopMetricsProofReader --project="$project" --format=json
    args+=(--proof-role "$dir/proof-role.json")
  fi
  capture "$dir/secrets.json" gcloud secrets list --project="$project" --format=json
  valid 'type == "array" and all(.[]; (.name | type) == "string") and ([.[].name] | length == (unique | length))' "$dir/secrets.json"
  args+=(--secrets-list "$dir/secrets.json")
  if jq -e --arg name "$secret_resource" --arg alt "projects/$project/secrets/stoop-metrics-pkey" 'any(.[]; .name == $name or .name == $alt)' "$dir/secrets.json" >/dev/null; then
    capture "$dir/secret-policy.json" gcloud secrets get-iam-policy stoop-metrics-pkey --project="$project" --format=json
    args+=(--secret-policy "$dir/secret-policy.json")
  fi
  capture "$dir/pools.json" gcloud iam workload-identity-pools list --project="$project" --location=global --show-deleted --format=json
  valid 'type == "array" and all(.[]; (.name | type) == "string") and ([.[].name] | length == (unique | length))' "$dir/pools.json"
  args+=(--pools "$dir/pools.json")
  pool_present=$(jq -r --arg name "$pool_resource" 'any(.[]; .name == $name)' "$dir/pools.json")
else
  pool_present=true
  capture "$dir/proof-role.json" gcloud iam roles describe stoopMetricsProofReader --project="$project" --format=json
  capture "$dir/secret-policy.json" gcloud secrets get-iam-policy stoop-metrics-pkey --project="$project" --format=json
  args+=(--proof-role "$dir/proof-role.json" --secret-policy "$dir/secret-policy.json")
fi

if [[ $pool_present == true ]]; then
  capture "$dir/pool.json" gcloud iam workload-identity-pools describe stoop-github --project="$project" --location=global --format=json
  capture "$dir/providers.json" gcloud iam workload-identity-pools providers list --project="$project" --location=global --workload-identity-pool=stoop-github --show-deleted --format=json
  valid 'type == "array"' "$dir/providers.json"
  if [[ $mode == gcp ]]; then args+=(--pool "$dir/pool.json"); fi
  args+=(--providers "$dir/providers.json")
  if [[ $mode == gcp ]] || jq -e 'length > 0' "$dir/providers.json" >/dev/null; then
    capture "$dir/provider.json" gcloud iam workload-identity-pools providers describe stoop-main --project="$project" --location=global --workload-identity-pool=stoop-github --format=json
    args+=(--provider "$dir/provider.json")
  fi
fi

# Classify every distinct role at project, ancestor and account-policy scope
# from its current definition. Do not infer permissions from a role name.
if ! jq -r '[.bindings[]?.role] | .[]' "$dir/project-policy.json" > "$dir/role-names" 2>"$dir/error" ||
   ! jq -r '[.[] | .policy.bindings[]?.role] | .[]' "$dir/ancestors.json" >> "$dir/role-names" 2>"$dir/error"; then
  echo 'Could not enumerate IAM roles.' >&2
  exit 1
fi
for account_policy in "$dir"/account-*.json; do
  [[ -f $account_policy ]] || continue
  if ! jq -r '[.bindings[]?.role] | .[]' "$account_policy" >> "$dir/role-names" 2>"$dir/error"; then
    echo 'Could not enumerate service account policy roles.' >&2
    exit 1
  fi
done
# Inspect planned roles even on a fresh project, before any of them is granted.
cat >> "$dir/role-names" <<'ROLES'
roles/artifactregistry.admin
roles/datastore.owner
roles/firebasehosting.admin
roles/firebaserules.admin
roles/logging.configWriter
roles/serviceusage.serviceUsageConsumer
roles/run.admin
roles/cloudscheduler.admin
roles/datastore.indexAdmin
roles/artifactregistry.writer
roles/run.viewer
roles/logging.viewer
roles/firebaserules.viewer
roles/iam.workloadIdentityPoolViewer
roles/firebasehosting.viewer
roles/datastore.user
roles/iam.serviceAccountUser
roles/iam.workloadIdentityUser
ROLES
sort -u "$dir/role-names" > "$dir/unique-roles"
index=0
while IFS= read -r role; do
  case "$role" in
    roles/*)
      [[ $role =~ ^roles/[A-Za-z0-9._-]+$ ]] || { echo 'Unknown IAM role format.' >&2; exit 1; }
      capture "$dir/definition-$index.json" gcloud iam roles describe "$role" --format=json ;;
    projects/*/roles/*)
      [[ $role =~ ^projects/([0-9]+|[a-z][a-z0-9-]{4,28}[a-z0-9])/roles/([A-Za-z0-9._-]+)$ ]] || { echo 'Unknown IAM role format.' >&2; exit 1; }
      capture "$dir/definition-$index.json" gcloud iam roles describe "${BASH_REMATCH[2]}" --project="${BASH_REMATCH[1]}" --format=json ;;
    organizations/*/roles/*)
      [[ $role =~ ^organizations/([0-9]+)/roles/([A-Za-z0-9._-]+)$ ]] || { echo 'Unknown IAM role format.' >&2; exit 1; }
      capture "$dir/definition-$index.json" gcloud iam roles describe "${BASH_REMATCH[2]}" --organization="${BASH_REMATCH[1]}" --format=json ;;
    *) echo 'Unknown IAM role format.' >&2; exit 1 ;;
  esac
  args+=(--role-definition "$dir/definition-$index.json")
  index=$((index + 1))
done < "$dir/unique-roles"

if ! python3 "$checker" "${args[@]}" >"$dir/check.out" 2>"$dir/check.err"; then
  echo 'Cloud trust check failed; inspect the policies privately.' >&2
  exit 1
fi
echo 'Cloud trust matches the collector contract.'

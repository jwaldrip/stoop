#!/usr/bin/env bash
set -euo pipefail
if [[ $# != 3 || ! "$1" =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ || ! "$2" =~ ^[0-9]+$ || ! "$3" =~ ^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$ || "$3" == *..* ]]; then
  echo 'usage: verify-cloud-trust.sh PROJECT_ID PROJECT_NUMBER STATE_BUCKET' >&2
  exit 2
fi
project=$1
number=$2
bucket=$3
umask 077
dir="$(mktemp -d "${RUNNER_TEMP:-/tmp}/stoop-trust.XXXXXXXX")"
trap 'rm -rf -- "$dir"' EXIT

gcloud projects describe "$project" --format=json > "$dir/project.json"
jq -e --arg project "$project" --arg number "$number" '.projectId == $project and (.projectNumber | tostring) == $number' "$dir/project.json" > /dev/null
gcloud iam roles describe stoopMetricsProofReader --project="$project" --format=json > "$dir/role.json"
python3 collector/terraform/check-trust.py proof-role --project-id "$project" "$dir/role.json"
gcloud iam workload-identity-pools describe stoop-github --project="$project" --location=global --format=json > "$dir/pool.json"
gcloud iam workload-identity-pools providers list --project="$project" --location=global --workload-identity-pool=stoop-github --show-deleted --format=json > "$dir/providers.json"
gcloud iam workload-identity-pools providers describe stoop-main --project="$project" --location=global --workload-identity-pool=stoop-github --format=json > "$dir/provider.json"
gcloud projects get-iam-policy "$project" --format=json > "$dir/project-policy.json"
gcloud secrets get-iam-policy stoop-metrics-pkey --project="$project" --format=json > "$dir/secret-policy.json"
gcloud storage buckets get-iam-policy "gs://$bucket" --format=json > "$dir/bucket-policy.json"
gcloud iam service-accounts list --project="$project" --format=json > "$dir/accounts.json"
jq -e 'type == "array" and all(.[]; (.email | type) == "string") and ([.[].email] | length == (unique | length))' "$dir/accounts.json" > /dev/null
args=(gcp --project-id "$project" --project-number "$number" --pool "$dir/pool.json" --providers "$dir/providers.json" --provider "$dir/provider.json" --project-policy "$dir/project-policy.json" --secret-policy "$dir/secret-policy.json" --service-accounts-list "$dir/accounts.json" --bucket "$bucket" --bucket-policy "$dir/bucket-policy.json")
for ident in bootstrap deploy proof run; do
  email="stoop-metrics-$ident@$project.iam.gserviceaccount.com"
  gcloud iam service-accounts get-iam-policy "$email" --project="$project" --format=json > "$dir/$ident-policy.json"
  args+=(--service-account "$ident=$dir/$ident-policy.json")
done
index=0
while IFS= read -r email; do
  [[ "$email" =~ ^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+$ ]] || { echo 'Invalid service account inventory.' >&2; exit 1; }
  file="$dir/keys-$index.json"
  gcloud iam service-accounts keys list --iam-account="$email" --project="$project" --managed-by=user --format=json > "$file"
  args+=(--keys "$email=$file")
  index=$((index+1))
done < <(jq -r '.[].email' "$dir/accounts.json")
python3 collector/terraform/check-trust.py "${args[@]}"

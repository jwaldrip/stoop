#!/usr/bin/env bash
# Runs only on main with a read-only Google identity.
set +x
set -euo pipefail
umask 077
src=${1:?usage: plan-readonly.sh TERRAFORM_ROOT GUARD}
guard=${2:?usage: plan-readonly.sh TERRAFORM_ROOT GUARD}
dir=$(mktemp -d "${RUNNER_TEMP:-/tmp}/stoop-dns-plan.XXXXXXXX")
override="$src/stoop_dns_backend_override.tf"
if [[ -e "$override" ]]; then
  printf 'Unexpected Terraform backend override already exists.\n' >&2
  rm -rf -- "$dir"
  exit 1
fi
cleanup() { rm -f -- "$override"; rm -rf -- "$dir"; }
trap cleanup EXIT
# An override changes only the backend. Terraform reads every other input from
# the same checkout and paths as apply, including tfvars and referenced files.
python3 - "$override" "$dir/terraform.tfstate" <<'PY'
import json, sys
from pathlib import Path
Path(sys.argv[1]).write_text('terraform {\n  backend "local" {\n    path = ' + json.dumps(sys.argv[2]) + '\n  }\n}\n')
PY
export TF_DATA_DIR="$dir/data"
log="$dir/terraform.log"
token=$(gcloud auth print-access-token 2>"$log")
[[ -n "$token" ]] || { printf 'Cannot obtain preview access token.\n' >&2; exit 1; }
url='https://storage.googleapis.com/storage/v1/b/stoop-build-dns-tfstate/o/dns%2Fdefault.tfstate?alt=media'
status=$(curl --silent --show-error --config <(printf 'header = "Authorization: Bearer %s"\n' "$token") --output "$dir/terraform.tfstate" --write-out '%{http_code}' "$url" 2>"$log") || {
  unset token
  printf 'State read failed.\n' >&2
  exit 1
}
unset token
case "$status" in
  200) ;;
  404) rm -f "$dir/terraform.tfstate" ;;
  *) printf 'State read returned HTTP %s; refusing to plan.\n' "$status" >&2; exit 1 ;;
esac
# Initialization fills only the temporary provider cache and local backend.
terraform -chdir="$src" init -input=false -no-color -lockfile=readonly >"$log" 2>&1 || {
  printf 'Read-only Terraform initialization failed.\n' >&2
  exit 1
}
terraform -chdir="$src" plan -input=false -no-color -lock=false -out="$dir/plan.tfplan" >"$log" 2>&1 || {
  printf 'Read-only Terraform plan failed.\n' >&2
  exit 1
}
terraform -chdir="$src" show -json "$dir/plan.tfplan" >"$dir/plan.json"
python3 "$guard" "$dir/plan.json" --fingerprint "$dir/fingerprint"
printf 'fingerprint=%s\n' "$(<"$dir/fingerprint")" >> "$GITHUB_OUTPUT"
terraform -chdir="$src" show -no-color "$dir/plan.tfplan" >> "$GITHUB_STEP_SUMMARY"

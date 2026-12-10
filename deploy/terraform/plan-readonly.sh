#!/usr/bin/env bash
# Runs on trusted same-repository PRs with a read-only Google identity.
set +x
set -euo pipefail
umask 077
src=${1:?usage: plan-readonly.sh PROPOSED_TERRAFORM TRUSTED_GUARD}
guard=${2:?usage: plan-readonly.sh PROPOSED_TERRAFORM TRUSTED_GUARD}
dir=$(mktemp -d "${RUNNER_TEMP:-/tmp}/stoop-dns-plan.XXXXXXXX")
trap 'rm -rf -- "$dir"' EXIT
cp "$src"/*.tf "$src/.terraform.lock.hcl" "$dir/"
# Initializing the GCS backend can create state; use a private local backend.
python3 - "$dir/terraform.tf" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
text = path.read_text()
old = '''  backend "gcs" {
    bucket = "waldrip-net-terraform-state"
    prefix = "stoop"
  }'''
if text.count(old) != 1:
    raise SystemExit("unexpected backend declaration")
path.write_text(text.replace(old, '  backend "local" {}'))
PY
log="$dir/terraform.log"
token=$(gcloud auth print-access-token 2>"$log")
[[ -n "$token" ]] || { printf 'Cannot obtain preview access token.\n' >&2; exit 1; }
url='https://storage.googleapis.com/storage/v1/b/waldrip-net-terraform-state/o/stoop%2Fdefault.tfstate?alt=media'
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
# Provider installation is setup; the plan and guard run under the calling stoop trace.
terraform -chdir="$dir" init -input=false -no-color -lockfile=readonly >"$log" 2>&1 || {
  printf 'Read-only Terraform initialization failed.\n' >&2
  exit 1
}
terraform -chdir="$dir" plan -input=false -no-color -lock=false -out="$dir/plan.tfplan" >"$log" 2>&1 || {
  printf 'Read-only Terraform plan failed.\n' >&2
  exit 1
}
terraform -chdir="$dir" show -json "$dir/plan.tfplan" >"$dir/plan.json"
python3 "$guard" "$dir/plan.json" --fingerprint "$dir/fingerprint"
printf 'fingerprint=%s\n' "$(<"$dir/fingerprint")" >> "$GITHUB_OUTPUT"
terraform -chdir="$dir" show -no-color "$dir/plan.tfplan" >> "$GITHUB_STEP_SUMMARY"

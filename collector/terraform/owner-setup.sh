#!/usr/bin/env bash
set +x
# Owner-operated setup. The CI workflows remain disabled until separately approved.
set -euo pipefail

if [[ $# != 4 || ! $1 =~ ^(print|apply|verify|passes-print|passes-apply|passes-verify|reports-print|reports-prepare|reports-apply|reports-verify|reports-bitbucket-print|reports-bitbucket-apply)$ ]]; then
  echo 'usage: owner-setup.sh {print|apply|verify|passes-print|passes-apply|passes-verify|reports-print|reports-prepare|reports-apply|reports-verify|reports-bitbucket-print|reports-bitbucket-apply} PROJECT_ID PROJECT_NUMBER STATE_BUCKET' >&2
  exit 2
fi
mode=$1 project=$2 number=$3 bucket=$4
passes_mode=false
reports_mode=false
bitbucket_mode=false
if [[ $mode == reports-bitbucket-* ]]; then
  bitbucket_mode=true
  mode=${mode#reports-bitbucket-}
fi
if [[ $mode == reports-* ]]; then
  reports_mode=true
  mode=${mode#reports-}
fi
if [[ $mode == passes-* ]]; then
  passes_mode=true
  mode=${mode#passes-}
fi
[[ $project =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ && $number =~ ^[0-9]+$ && $bucket =~ ^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$ && $bucket != *..* ]] || { echo 'invalid project, project number or bucket' >&2; exit 2; }
script_dir=$(cd -- "${0%/*}" && pwd -P)
checker=$script_dir/check-trust.py
repo=jwaldrip/stoop
api=repos/$repo
pool=stoop-github
provider=stoop-main
pool_resource=projects/$number/locations/global/workloadIdentityPools/$pool
provider_resource=$pool_resource/providers/$provider
bootstrap_apply=stoop-metrics-bootstrap-apply@$project.iam.gserviceaccount.com
deploy_apply=stoop-metrics-deploy-apply@$project.iam.gserviceaccount.com
plan=stoop-metrics-plan@$project.iam.gserviceaccount.com
runtime=stoop-metrics-run@$project.iam.gserviceaccount.com
proof_permissions='artifactregistry.repositories.get,cloudscheduler.jobs.get,datastore.databases.getMetadata,datastore.indexes.get,datastore.indexes.list,datastore.schemas.get,datastore.schemas.list,firebase.projects.get,iam.roles.get,iam.serviceAccountKeys.list,iam.serviceAccounts.getIamPolicy,iam.serviceAccounts.list,orgpolicy.policies.get,orgpolicy.policies.list,resourcemanager.projects.get,resourcemanager.projects.getIamPolicy,secretmanager.secrets.get,secretmanager.secrets.getIamPolicy,secretmanager.versions.get,serviceusage.services.use,storage.buckets.get,storage.buckets.getIamPolicy,storage.hmacKeys.list,storage.managedFolders.getIamPolicy,storage.managedFolders.list'
trust=$script_dir/../scripts/verify-cloud-trust.sh
umask 077
tmp=${TMPDIR:-/tmp}/stoop-metrics-owner-$$

show_plain() { printf '%q ' "$@"; printf '\n'; }
show() { if [[ $mode == print ]]; then printf '# '; fi; show_plain "$@"; }
run() { show "$@"; if [[ $mode != print ]]; then "$@"; fi; }
capture() {
  local file=$1; shift
  show "$@" | { IFS= read -r line; printf '%s> %q\n' "$line" "$file"; }
  if [[ $mode != print ]]; then "$@" > "$file"; fi
}
retry() {
  local attempt
  show "$@"
  [[ $mode == print ]] && return 0
  for attempt in 1 2 3 4 5 6; do
    if "$@" >"$tmp/iam-write.json" 2>"$tmp/iam-write-error"; then return 0; fi
    [[ $attempt == 6 ]] && break
    sleep 10
  done
  echo 'IAM operation failed after six attempts' >&2
  return 1
}
notice() { printf '# %s\n' "$*"; }

if [[ $mode == print && $passes_mode == false && $reports_mode == false && $bitbucket_mode == false ]]; then
  notice 'REVIEW ONLY: operations below include conditional create branches.'
  notice 'After review, copy only this one invocation (without the leading comment) to perform the reviewed setup:'
  show "$script_dir/owner-setup.sh" apply "$project" "$number" "$bucket"
  notice 'Do not execute the remaining operations as a batch.'
fi

# print creates no files and invokes neither authentication nor remote APIs.
run mkdir -m 700 "$tmp"
if [[ $mode != print ]]; then trap 'rm -rf -- "$tmp"' EXIT; fi

owner_identity() {
  if [[ $mode == print ]]; then
    notice 'Require non-impersonated credentials and exactly one active user; hash user: plus the case-folded email without printing either.'
    echo '# gcloud auth list --filter=status:ACTIVE --format="value(account)" > "$tmp/active-accounts"'
    echo '# gcloud config get auth/impersonate_service_account > "$tmp/impersonation"'
    return
  fi
  [[ -z ${CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT+x} && -z ${CLOUDSDK_AUTH_ACCESS_TOKEN_FILE+x} ]] || {
    echo 'Impersonated or access-token-file credentials are not permitted.' >&2; return 1;
  }
  gcloud auth list --filter=status:ACTIVE --format='value(account)' > "$tmp/active-accounts" 2>"$tmp/auth-error" || {
    echo 'Cannot read the active account.' >&2; return 1;
  }
  gcloud config get auth/impersonate_service_account > "$tmp/impersonation" 2>"$tmp/auth-error" || {
    echo 'Cannot read impersonation configuration.' >&2; return 1;
  }
  local impersonation
  impersonation=$(<"$tmp/impersonation")
  [[ -z $impersonation || $impersonation == '(unset)' ]] || {
    echo 'Impersonated credentials are not permitted.' >&2; return 1;
  }
  owner_sha256=$(python3 - "$tmp/active-accounts" <<'PY'
import hashlib
from pathlib import Path
import sys

accounts = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
if len(accounts) != 1:
    sys.exit("Exactly one active user is required.")
email = accounts[0].casefold()
if email != email.strip() or email.count("@") != 1 or any(c.isspace() for c in email) or email.endswith(".gserviceaccount.com"):
    sys.exit("The active account must be a user.")
local, domain = email.split("@")
if not local or not domain:
    sys.exit("The active account must be a user.")
print(hashlib.sha256(("user:" + email).encode("utf-8")).hexdigest())
PY
  )
  [[ $owner_sha256 =~ ^[0-9a-f]{64}$ ]] || return 1
}

check_variables() {
  capture "$tmp/variables.json" gh api "$api/actions/variables?per_page=100"
  if [[ $mode == print ]]; then
    notice 'Refuse METRICS_DEPLOYER, a legacy owner variable, and any conflicting repository variable before every write.'
    return
  fi
  jq -e --arg p "$project" --arg n "$number" --arg w "$provider_resource" --arg b "$bucket" --arg mode "${1:-$mode}" '
    . as $doc |
    ({"METRICS_GCP_PROJECT":$p,"METRICS_GCP_PROJECT_NUMBER":$n,"METRICS_WIF_PROVIDER":$w,"METRICS_TF_STATE_BUCKET":$b}) as $expected |
    .total_count == (.variables | length) and
    all(.variables[]; (.name | type) == "string" and (.value | type) == "string") and
    ([.variables[].name] | length == (unique | length)) and
    all(.variables[]; .name != "METRICS_DEPLOYER" and .name != "METRICS_OWNER_PRINCIPAL_SHA256") and
    all($expected | to_entries[];
      . as $entry | [$doc.variables[] | select(.name == $entry.key)] as $found |
      ($found | length) <= 1 and all($found[]; .value == $entry.value) and
      ($mode != "verify" or ($found | length) == 1))
  ' "$tmp/variables.json" >/dev/null || { echo 'Repository variables are missing, obsolete, or conflict with the setup.' >&2; return 1; }
}

check_owner_secret() {
  local requirement=$1
  capture "$tmp/actions-secrets.json" gh secret list --repo "$repo" --json name
  if [[ $mode == print ]]; then
    notice "Require the owner secret to be $requirement; its value cannot be read back."
    return
  fi
  jq -e --arg requirement "$requirement" '
    type == "array" and all(.[]; (.name | type) == "string") and
    ([.[].name] | length == (unique | length)) and
    ([.[] | select(.name == "METRICS_OWNER_PRINCIPAL_SHA256")] | length) ==
      (if $requirement == "present" then 1 else 0 end)
  ' "$tmp/actions-secrets.json" >/dev/null || {
    echo 'Owner secret presence differs; replacing an existing secret requires separate authorization.' >&2; return 1;
  }
}

inspect_environments() {
  local environment present
  capture "$tmp/environments.json" gh api "$api/environments?per_page=100"
  run jq -e '.total_count == (.environments | length) and all(.environments[]; (.name | type) == "string") and ([.environments[].name] | length == (unique | length))' "$tmp/environments.json"
  for environment in production-bootstrap production; do
    present=false
    if [[ $mode != print ]]; then present=$(jq -r --arg e "$environment" 'any(.environments[]; .name == $e)' "$tmp/environments.json"); fi
    if [[ $mode == print || $present == true ]]; then
      capture "$tmp/environment-before.json" gh api "$api/environments/$environment"
      run jq -e --arg e "$environment" '.name == $e and (.deployment_branch_policy == null or (.deployment_branch_policy.custom_branch_policies == true and .deployment_branch_policy.protected_branches == false)) and all(.protection_rules[]?; .type == "branch_policy" or (.type == "wait_timer" and .wait_timer == 0) or (.type == "required_reviewers" and .prevent_self_review == false and (.reviewers | length) == 1 and .reviewers[0].type == "User" and .reviewers[0].reviewer.id == 43164))' "$tmp/environment-before.json"
      if [[ $mode == print ]] || jq -e '.deployment_branch_policy.custom_branch_policies == true' "$tmp/environment-before.json" >/dev/null; then
        capture "$tmp/branches-before.json" gh api "$api/environments/$environment/deployment-branch-policies?per_page=100"
        run jq -e '.total_count == (.branch_policies | length) and all(.branch_policies[]; .name == "main" and .type == "branch") and .total_count <= 1' "$tmp/branches-before.json"
      fi
    fi
  done
}

check_cloud_trust() {
  local phase=$1 provisioned=${2-}
  if [[ $mode == print ]]; then
    notice 'Read STOOP_REPORTS_PROVISIONED from repository variables, unless explicitly checking the completed reports configuration.'
    printf '# TF_VAR_reports_provisioned=%s %q %q %q %q %q "$owner_sha256" --owner-report\n' "${provisioned:-\$reports_provisioned}" "$trust" "$phase" "$project" "$number" "$bucket"
  else
    if [[ -z $provisioned ]]; then
      capture "$tmp/trust-variables.json" gh api "$api/actions/variables?per_page=100"
      provisioned=$(jq -er '
        . as $doc | select(.total_count == (.variables | length)) |
        [.variables[] | select(.name == "STOOP_REPORTS_PROVISIONED") | .value] |
        select(length <= 1 and all(.[]; . == "true" or . == "false")) |
        if length == 0 then "false" else .[0] end
      ' "$tmp/trust-variables.json") || { echo 'Invalid reports provisioning variable.' >&2; return 1; }
    fi
    TF_VAR_reports_provisioned=$provisioned "$trust" "$phase" "$project" "$number" "$bucket" "$owner_sha256" --owner-report
  fi
}

reports_account=stoop-metrics-reports-run@$project.iam.gserviceaccount.com
reports_secrets=(stoop-reports-app-key stoop-reports-oauth-secret stoop-reports-session-key)
bitbucket_secrets=(stoop-reports-bitbucket-secret stoop-reports-signing-key)

reports_status() {
  capture "$tmp/reports-variables.json" gh api "$api/actions/variables?per_page=100"
  run jq -e '
    .total_count == (.variables | length) and
    all(.variables[]; (.name | type) == "string" and (.value | type) == "string") and
    ([.variables[].name] | length == (unique | length)) and
    all(.variables[] | select(.name == "STOOP_REPORTS_PROVISIONED"); .value == "true" or .value == "false")
  ' "$tmp/reports-variables.json"
  reports_provisioned=$(jq -r '[.variables[] | select(.name == "STOOP_REPORTS_PROVISIONED") | .value] | .[0] // "false"' "$tmp/reports-variables.json")
}

reports_no_runs() {
  local status
  for status in queued in_progress waiting pending requested; do
    capture "$tmp/reports-runs.json" gh api "$api/actions/workflows/collector.yml/runs?per_page=100&status=$status"
    run jq -e '.total_count == 0 and .workflow_runs == []' "$tmp/reports-runs.json"
  done
}

reports_inventory() {
  capture "$tmp/reports-accounts.json" gcloud iam service-accounts list --project="$project" --format=json
  run jq -e 'type == "array" and all(.[]; (.email | type) == "string") and ([.[].email] | length == (unique | length))' "$tmp/reports-accounts.json"
  reports_account_present=$(jq -r --arg e "$reports_account" 'any(.[]; .email == $e)' "$tmp/reports-accounts.json")
  capture "$tmp/reports-secrets.json" gcloud secrets list --project="$project" --format=json
  run jq -e 'type == "array" and all(.[]; (.name | type) == "string") and ([.[].name] | length == (unique | length))' "$tmp/reports-secrets.json"
}

reports_inspect_secrets() {
  local purpose=$1 name present
  for name in "${reports_secrets[@]}"; do
    present=$(jq -r --arg p "$project" --arg n "$number" --arg s "$name" 'any(.[]; .name == ("projects/" + $p + "/secrets/" + $s) or .name == ("projects/" + $n + "/secrets/" + $s))' "$tmp/reports-secrets.json")
    if [[ $present == false ]]; then
      [[ $purpose == prepare ]] || { echo "Missing reports secret container: $name" >&2; return 1; }
      continue
    fi
    capture "$tmp/$name.json" gcloud secrets describe "$name" --project="$project" --format=json
    run jq -e '.replication.automatic != null and (.replication | keys) == ["automatic"]' "$tmp/$name.json"
    capture "$tmp/$name-policy.json" gcloud secrets get-iam-policy "$name" --project="$project" --format=json
    if [[ $reports_account_present == true ]]; then
      run jq -e --arg m "serviceAccount:$reports_account" '
        (.bindings // []) == [{"role":"roles/secretmanager.secretAccessor","members":[$m]}]
      ' "$tmp/$name-policy.json" || {
        echo "Partial or conflicting reports cloud state: inspect $name policy and the reports account, its keys and project/account IAM before resuming; no resources were changed." >&2
        return 1
      }
    else
      run jq -e 'type == "object" and ((has("bindings") | not) or .bindings == [])' "$tmp/$name-policy.json"
    fi
    capture "$tmp/$name-versions.json" gcloud secrets versions list "$name" --project="$project" --format=json
    if [[ $purpose == prepare ]]; then
      run jq -e 'type == "array" and length == 0' "$tmp/$name-versions.json"
    else
      run jq -e --arg p "$project" --arg n "$number" --arg s "$name" '
        type == "array" and length == 1 and
        (.[0].name == ("projects/" + $p + "/secrets/" + $s + "/versions/1") or
         .[0].name == ("projects/" + $n + "/secrets/" + $s + "/versions/1")) and
        .[0].state == "ENABLED"
      ' "$tmp/$name-versions.json"
    fi
  done
}

reports_metadata() {
  local expected_state=$1
  jq -e --arg app "$STOOP_REPORTS_GITHUB_APP_ID" --arg client "$STOOP_REPORTS_GITHUB_CLIENT_ID" --arg state "$expected_state" '
    [.variables[] | select(.name == "STOOP_REPORTS_GITHUB_APP_ID")] as $appvars |
    [.variables[] | select(.name == "STOOP_REPORTS_GITHUB_CLIENT_ID")] as $clientvars |
    all($appvars[]; .value == $app) and all($clientvars[]; .value == $client) and
    ($state != "complete" or (($appvars | length) == 1 and ($clientvars | length) == 1))
  ' "$tmp/reports-variables.json" >/dev/null || { echo 'Reports GitHub App metadata conflicts or is incomplete.' >&2; return 1; }
}

reports_verify() {
  reports_status
  [[ $reports_provisioned == true ]] || { echo 'Reports provisioning variable is not true.' >&2; return 1; }
  reports_inventory
  [[ $reports_account_present == true ]] || { echo 'Reports account is missing.' >&2; return 1; }
  reports_inspect_secrets verify
  check_cloud_trust gcp true
  capture "$tmp/reports-actions-secrets.json" gh secret list --repo "$repo" --json name
  run jq -e 'type == "array" and ([.[].name] | length == (unique | length)) and ([.[] | select(.name == "METRICS_REPORTS_OWNERS")] | length) == 1' "$tmp/reports-actions-secrets.json"
  run jq -e '[.variables[] | select(.name == "STOOP_REPORTS_GITHUB_APP_ID") | .value] as $a | [.variables[] | select(.name == "STOOP_REPORTS_GITHUB_CLIENT_ID") | .value] as $c | ($a | length) == 1 and ($c | length) == 1 and ($a[0] | test("^[1-9][0-9]*$")) and ($c[0] | test("^[A-Za-z0-9_][A-Za-z0-9_.-]*$"))' "$tmp/reports-variables.json"
}

if [[ $bitbucket_mode == true ]]; then
  if [[ $mode == print ]]; then
    notice 'Review only. This opt-in mode creates the two empty Bitbucket secret containers and grants only the reports runtime access.'
    show "$script_dir/owner-setup.sh" reports-bitbucket-apply "$project" "$number" "$bucket"
    for name in "${bitbucket_secrets[@]}"; do
      show gcloud secrets create "$name" --project="$project" --replication-policy=automatic --quiet
      show gcloud secrets add-iam-policy-binding "$name" --project="$project" --member="serviceAccount:$reports_account" --role=roles/secretmanager.secretAccessor --condition=None --quiet
    done
    exit 0
  fi

  owner_identity
  check_variables verify
  check_owner_secret present
  inspect_environments
  for environment in production-bootstrap production; do
    capture "$tmp/environment.json" gh api "$api/environments/$environment"
    capture "$tmp/branches.json" gh api "$api/environments/$environment/deployment-branch-policies?per_page=100"
    run python3 "$checker" environment "$tmp/environment.json" "$tmp/branches.json"
  done
  reports_verify
  reports_no_runs
  reports_inventory

  # Validate both existing containers before writing either, so conflicts fail closed.
  for name in "${bitbucket_secrets[@]}"; do
    if jq -e --arg p "$project" --arg n "$number" --arg s "$name" 'any(.[]; .name == ("projects/" + $p + "/secrets/" + $s) or .name == ("projects/" + $n + "/secrets/" + $s))' "$tmp/reports-secrets.json" >/dev/null; then
      capture "$tmp/$name.json" gcloud secrets describe "$name" --project="$project" --format=json
      run jq -e '.replication.automatic != null and (.replication | keys) == ["automatic"]' "$tmp/$name.json"
      capture "$tmp/$name-policy.json" gcloud secrets get-iam-policy "$name" --project="$project" --format=json
      run jq -e --arg m "serviceAccount:$reports_account" '
        type == "object" and ((.bindings // []) == [] or
        (.bindings // []) == [{"role":"roles/secretmanager.secretAccessor","members":[$m]}])
      ' "$tmp/$name-policy.json"
      capture "$tmp/$name-versions.json" gcloud secrets versions list "$name" --project="$project" --format=json
      run jq -e 'type == "array" and length == 0' "$tmp/$name-versions.json"
    fi
  done
  reports_no_runs
  for name in "${bitbucket_secrets[@]}"; do
    if ! jq -e --arg p "$project" --arg n "$number" --arg s "$name" 'any(.[]; .name == ("projects/" + $p + "/secrets/" + $s) or .name == ("projects/" + $n + "/secrets/" + $s))' "$tmp/reports-secrets.json" >/dev/null; then
      run gcloud secrets create "$name" --project="$project" --replication-policy=automatic --quiet
      capture "$tmp/$name-policy.json" gcloud secrets get-iam-policy "$name" --project="$project" --format=json
    fi
    if jq -e '(.bindings // []) == []' "$tmp/$name-policy.json" >/dev/null; then
      retry gcloud secrets add-iam-policy-binding "$name" --project="$project" --member="serviceAccount:$reports_account" --role=roles/secretmanager.secretAccessor --condition=None --quiet
    fi
    capture "$tmp/$name-policy.json" gcloud secrets get-iam-policy "$name" --project="$project" --format=json
    run jq -e --arg m "serviceAccount:$reports_account" '(.bindings // []) == [{"role":"roles/secretmanager.secretAccessor","members":[$m]}]' "$tmp/$name-policy.json"
  done
  exit 0
fi

if [[ $reports_mode == true ]]; then
  if [[ $mode == print ]]; then
    notice 'Review only. Prepare and apply refuse active collector runs. Retry setup after the run finishes.'
    notice 'Run reports-prepare to create only missing empty automatic-replication containers.'
    show "$script_dir/owner-setup.sh" reports-prepare "$project" "$number" "$bucket"
    for name in "${reports_secrets[@]}"; do
      show gcloud secrets create "$name" --project="$project" --replication-policy=automatic --quiet
    done
    notice 'After App enrollment, the owner adds exactly version 1 to each container separately.'
    notice 'For reports-apply, provide public App and client IDs in STOOP_REPORTS_GITHUB_APP_ID and STOOP_REPORTS_GITHUB_CLIENT_ID.'
    notice 'Pipe 1 to 100 distinct GitHub owner account IDs (repository_owner_id) on stdin as one comma-separated line. Use 1 to 16 digits per ID, no leading zeros or spaces.'
    show "$script_dir/owner-setup.sh" reports-apply "$project" "$number" "$bucket"
    notice 'The apply verifies owner and cloud trust, existing resources, metadata, and no active collector run before writes.'
    notice 'It creates the reports identity if absent, then writes only these grants:'
    show gcloud iam service-accounts create stoop-metrics-reports-run --project="$project" --display-name='Stoop reports runtime' --quiet
    show gcloud projects add-iam-policy-binding "$project" --member="serviceAccount:$reports_account" --role=roles/datastore.user "--condition=expression=resource.name=='projects/$project/databases/reports',title=stoop-reports-database" --quiet
    show gcloud iam service-accounts add-iam-policy-binding "$reports_account" --project="$project" --member="serviceAccount:$deploy_apply" --role=roles/iam.serviceAccountUser --condition=None --quiet
    for name in "${reports_secrets[@]}"; do
      show gcloud secrets add-iam-policy-binding "$name" --project="$project" --member="serviceAccount:$reports_account" --role=roles/secretmanager.secretAccessor --condition=None --quiet
    done
    notice 'Run the complete cloud trust check with reports provisioned true before any GitHub write.'
    check_cloud_trust gcp true
    notice 'Set STOOP_REPORTS_GITHUB_APP_ID and STOOP_REPORTS_GITHUB_CLIENT_ID, then send the owner CSV through stdin to gh secret set METRICS_REPORTS_OWNERS.'
    echo '# gh variable set STOOP_REPORTS_GITHUB_APP_ID --repo jwaldrip/stoop --body "$STOOP_REPORTS_GITHUB_APP_ID"'
    echo '# gh variable set STOOP_REPORTS_GITHUB_CLIENT_ID --repo jwaldrip/stoop --body "$STOOP_REPORTS_GITHUB_CLIENT_ID"'
    echo '# printf %s "$reports_owners" | gh secret set METRICS_REPORTS_OWNERS --repo jwaldrip/stoop'
    notice 'Set STOOP_REPORTS_PROVISIONED=true last; then run reports-verify. Activation remains separately controlled.'
    show gh variable set STOOP_REPORTS_PROVISIONED --repo "$repo" --body true
    show "$script_dir/owner-setup.sh" reports-verify "$project" "$number" "$bucket"
    notice 'If the owner list already exists, inspect the interrupted setup and set STOOP_REPORTS_RESUME_SECRET=confirmed only when its replacement is intended.'
    notice 'Do not run these individual lines as a batch; use the reviewed owner-setup modes.'
    notice 'Interrupted partial cloud setup requires an explicit owner inspection of the account, project IAM, account IAM, keys, and three secret policies; this script will stop rather than alter partial state.'
    exit 0
  fi

  if [[ $mode == apply ]]; then
    [[ ! -t 0 ]] || { echo 'Pipe the owner list on stdin to avoid terminal echo.' >&2; exit 1; }
    unset reports_owners
    reports_owners=$(python3 -c '
import re
import sys

# At most 100 16-digit IDs, 99 commas and one optional line feed.
line = sys.stdin.buffer.read(1701)
ids = line.removesuffix(b"\n").split(b",")
if not (1 <= len(ids) <= 100 and len(set(ids)) == len(ids)
        and all(re.fullmatch(rb"[1-9][0-9]{0,15}", item) for item in ids)):
    sys.exit("Expected 1 to 100 distinct GitHub owner account IDs on stdin.")
sys.stdout.buffer.write(b",".join(ids))
')
  fi
  owner_identity
  check_variables verify
  check_owner_secret present
  inspect_environments
  for environment in production-bootstrap production; do
    capture "$tmp/environment.json" gh api "$api/environments/$environment"
    capture "$tmp/branches.json" gh api "$api/environments/$environment/deployment-branch-policies?per_page=100"
    run python3 "$checker" environment "$tmp/environment.json" "$tmp/branches.json"
  done
  reports_status
  if [[ $mode == verify ]]; then
    reports_verify
    exit 0
  fi
  [[ $reports_provisioned == false ]] || { echo 'Reports are already provisioned; use reports-verify.' >&2; exit 1; }
  reports_no_runs
  reports_inventory
  if [[ $mode == prepare && $reports_account_present == true ]]; then
    echo 'Reports identity already exists; inspect partial setup before proceeding.' >&2; exit 1
  fi
  if [[ $mode == apply ]]; then
    [[ ${STOOP_REPORTS_GITHUB_APP_ID:-} =~ ^[1-9][0-9]*$ && ${STOOP_REPORTS_GITHUB_CLIENT_ID:-} =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*$ ]] || {
      echo 'Set valid public App and client IDs in the environment.' >&2; exit 1;
    }
    reports_metadata partial
    capture "$tmp/reports-actions-secrets.json" gh secret list --repo "$repo" --json name
    run jq -e 'type == "array" and all(.[]; (.name | type) == "string") and ([.[].name] | length == (unique | length))' "$tmp/reports-actions-secrets.json"
    if [[ ${STOOP_REPORTS_RESUME_SECRET:-} != confirmed ]]; then
      run jq -e 'all(.[]; .name != "METRICS_REPORTS_OWNERS")' "$tmp/reports-actions-secrets.json" || {
        echo 'Reports owner list already exists. Inspect the interrupted setup, then set STOOP_REPORTS_RESUME_SECRET=confirmed to replace it.' >&2
        exit 1
      }
    fi
  fi
  reports_inspect_secrets "$mode"
  if [[ $reports_account_present == false ]]; then
    check_cloud_trust gcp false
  else
    check_cloud_trust gcp true || {
      echo 'Partial reports cloud state requires owner inspection of account keys, project and account IAM, and each secret policy before resumption; no resources were changed.' >&2
      exit 1
    }
  fi
  if [[ $mode == prepare ]]; then
    for name in "${reports_secrets[@]}"; do
      if ! jq -e --arg p "$project" --arg n "$number" --arg s "$name" 'any(.[]; .name == ("projects/" + $p + "/secrets/" + $s) or .name == ("projects/" + $n + "/secrets/" + $s))' "$tmp/reports-secrets.json" >/dev/null; then
        run gcloud secrets create "$name" --project="$project" --replication-policy=automatic --quiet
      fi
    done
    reports_inventory
    reports_inspect_secrets prepare
    exit 0
  fi
  # The identity and policy reads above can outlast the initial idle check.
  # Recheck immediately before the provisioning writes. This is not a lock.
  reports_no_runs
  if [[ $reports_account_present == false ]]; then
    run gcloud iam service-accounts create stoop-metrics-reports-run --project="$project" --display-name='Stoop reports runtime' --quiet
    retry gcloud projects add-iam-policy-binding "$project" --member="serviceAccount:$reports_account" --role=roles/datastore.user "--condition=expression=resource.name=='projects/$project/databases/reports',title=stoop-reports-database" --quiet
    retry gcloud iam service-accounts add-iam-policy-binding "$reports_account" --project="$project" --member="serviceAccount:$deploy_apply" --role=roles/iam.serviceAccountUser --condition=None --quiet
    for name in "${reports_secrets[@]}"; do
      retry gcloud secrets add-iam-policy-binding "$name" --project="$project" --member="serviceAccount:$reports_account" --role=roles/secretmanager.secretAccessor --condition=None --quiet
    done
  fi
  check_cloud_trust gcp true
  run gh variable set STOOP_REPORTS_GITHUB_APP_ID --repo "$repo" --body "$STOOP_REPORTS_GITHUB_APP_ID"
  run gh variable set STOOP_REPORTS_GITHUB_CLIENT_ID --repo "$repo" --body "$STOOP_REPORTS_GITHUB_CLIENT_ID"
  printf '%s' "$reports_owners" | gh secret set METRICS_REPORTS_OWNERS --repo "$repo"
  unset reports_owners
  run gh variable set STOOP_REPORTS_PROVISIONED --repo "$repo" --body true
  reports_verify
  exit 0
fi

passes_account=stoop-metrics-passes-run@$project.iam.gserviceaccount.com
passes_bucket=$project-passes
passes_lifecycle=$script_dir/passes/lifecycle.json

verify_passes() {
  capture "$tmp/passes-accounts.json" gcloud iam service-accounts list --project="$project" --format=json
  run jq -e --arg e "$passes_account" 'type == "array" and ([.[] | select(.email == $e and (.disabled // false) == false)] | length) == 1' "$tmp/passes-accounts.json"
  capture "$tmp/passes-bucket.json" gcloud storage buckets describe "gs://$passes_bucket" --raw --format=json
  capture "$tmp/passes-policy.json" gcloud storage buckets get-iam-policy "gs://$passes_bucket" --format=json
  run python3 "$checker" passes-bucket --project-id "$project" --project-number "$number" "$tmp/passes-bucket.json" "$tmp/passes-policy.json"
  capture "$tmp/passes-variables.json" gh api "$api/actions/variables?per_page=100"
  run jq -e '.total_count == (.variables | length) and ([.variables[] | select(.name == "STOOP_PASSES_PROVISIONED" and .value == "true")] | length) == 1' "$tmp/passes-variables.json"
  check_cloud_trust gcp
}

setup_passes() {
  check_cloud_trust preflight
  capture "$tmp/passes-token-role.json" gcloud iam roles describe roles/iam.serviceAccountTokenCreator --format=json
  run python3 "$checker" passes-token-role "$tmp/passes-token-role.json"
  capture "$tmp/passes-accounts.json" gcloud iam service-accounts list --project="$project" --format=json
  run jq -e 'type == "array" and all(.[]; (.email | type) == "string") and ([.[].email] | length == (unique | length))' "$tmp/passes-accounts.json"
  local account_present=false bucket_present=false
  if [[ $mode != print ]]; then account_present=$(jq -r --arg e "$passes_account" 'any(.[]; .email == $e)' "$tmp/passes-accounts.json"); fi
  if [[ $mode == print || $account_present == false ]]; then
    notice 'Only if the passes runtime account is absent:'
    run gcloud iam service-accounts create stoop-metrics-passes-run --project="$project" --display-name='Stoop passes runtime' --quiet
  fi
  capture "$tmp/passes-buckets.json" gcloud storage buckets list --project="$project" --format=json
  run jq -e 'type == "array" and all(.[]; (.name | type) == "string") and ([.[].name] | length == (unique | length))' "$tmp/passes-buckets.json"
  if [[ $mode != print ]]; then bucket_present=$(jq -r --arg n "$passes_bucket" 'any(.[]; .name == $n)' "$tmp/passes-buckets.json"); fi
  if [[ $mode == print || $bucket_present == false ]]; then
    notice 'Only if the passes bucket is absent:'
    run gcloud storage buckets create "gs://$passes_bucket" --project="$project" --location=us-central1 --default-storage-class=STANDARD --uniform-bucket-level-access --public-access-prevention --soft-delete-duration=0s --lifecycle-file="$passes_lifecycle" --quiet
  else
    capture "$tmp/passes-bucket.json" gcloud storage buckets describe "gs://$passes_bucket" --raw --format=json
    capture "$tmp/passes-policy.json" gcloud storage buckets get-iam-policy "gs://$passes_bucket" --format=json
    run python3 "$checker" passes-bucket --project-id "$project" --project-number "$number" --allow-missing "$tmp/passes-bucket.json" "$tmp/passes-policy.json"
  fi
  retry gcloud projects add-iam-policy-binding "$project" --member="serviceAccount:$passes_account" --role=roles/datastore.user "--condition=expression=resource.name=='projects/$project/databases/(default)',title=stoop-passes-database" --quiet
  retry gcloud iam service-accounts add-iam-policy-binding "$passes_account" --project="$project" --member="serviceAccount:$deploy_apply" --role=roles/iam.serviceAccountUser --condition=None --quiet
  retry gcloud iam service-accounts add-iam-policy-binding "$passes_account" --project="$project" --member="serviceAccount:$passes_account" --role=roles/iam.serviceAccountTokenCreator --condition=None --quiet
  retry gcloud storage buckets add-iam-policy-binding "gs://$passes_bucket" --member="serviceAccount:$passes_account" --role=roles/storage.objectUser --condition=None --quiet
  # Establish the trust and bucket proof before enabling CI to create the service.
  capture "$tmp/passes-bucket.json" gcloud storage buckets describe "gs://$passes_bucket" --raw --format=json
  capture "$tmp/passes-policy.json" gcloud storage buckets get-iam-policy "gs://$passes_bucket" --format=json
  run python3 "$checker" passes-bucket --project-id "$project" --project-number "$number" "$tmp/passes-bucket.json" "$tmp/passes-policy.json"
  check_cloud_trust gcp
  run gh variable set STOOP_PASSES_PROVISIONED --repo "$repo" --body true
}

if [[ $passes_mode == true ]]; then
  if [[ $mode == print ]]; then
    notice 'Review only. This operation provisions the passes runtime identity and private blob bucket.'
    show "$script_dir/owner-setup.sh" passes-apply "$project" "$number" "$bucket"
    owner_identity
    setup_passes
    verify_passes
  else
    owner_identity
    check_variables verify
    inspect_environments
    for environment in production-bootstrap production; do
      capture "$tmp/environment.json" gh api "$api/environments/$environment"
      capture "$tmp/branches.json" gh api "$api/environments/$environment/deployment-branch-policies?per_page=100"
      run python3 "$checker" environment "$tmp/environment.json" "$tmp/branches.json"
    done
    if [[ $mode == apply ]]; then setup_passes; fi
    verify_passes
  fi
  exit 0
fi

owner_identity
check_variables
if [[ $mode == apply || $mode == print ]]; then
  check_owner_secret absent
else
  check_owner_secret present
fi
inspect_environments

capture "$tmp/project.json" gcloud projects describe "$project" --format=json
run jq -e --arg p "$project" --arg n "$number" '.projectId == $p and (.projectNumber | tostring) == $n' "$tmp/project.json"
capture "$tmp/oidc.json" gh api "$api/actions/oidc/customization/sub"
run jq -e '.use_default == true and .use_immutable_subject == true and .sub_claim_prefix == "repo:jwaldrip@43164/stoop@1461965814"' "$tmp/oidc.json"
capture "$tmp/bucket.json" gcloud storage buckets describe "gs://$bucket" --raw --format=json
run python3 "$checker" bucket --project-number "$number" --bucket "$bucket" "$tmp/bucket.json"

# Every discovery is a list with a checked exit status and a validated array.
# An inaccessible API or malformed response is never interpreted as not found.
list_accounts() {
  capture "$tmp/accounts.json" gcloud iam service-accounts list --project="$project" --format=json
  run jq -e 'type == "array" and all(.[]; (.email | type) == "string") and ([.[].email] | length == (unique | length))' "$tmp/accounts.json"
}
list_pools() {
  capture "$tmp/pools.json" gcloud iam workload-identity-pools list --project="$project" --location=global --show-deleted --format=json
  run jq -e 'type == "array" and all(.[]; (.name | type) == "string" and (.state | type) == "string") and ([.[].name] | length == (unique | length))' "$tmp/pools.json"
}
list_providers() {
  capture "$tmp/providers.json" gcloud iam workload-identity-pools providers list --project="$project" --location=global --workload-identity-pool="$pool" --show-deleted --format=json
  run jq -e --arg n "$provider_resource" 'type == "array" and length <= 1 and all(.[]; .name == $n and .state == "ACTIVE" and (.disabled // false) == false)' "$tmp/providers.json"
}

# GitHub's API may ignore can_admins_bypass. The readback is mandatory before
# any cloud binding is written. If needed, the owner disables bypass in the UI.
configure_environment() {
  local environment=$1 count=0
  notice "Create or update the $environment environment."
  local env_json='{"wait_timer":0,"prevent_self_review":false,"reviewers":[],"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true},"can_admins_bypass":false}'
  if [[ $mode == print ]]; then printf '# '; fi
  printf 'printf %%s %q | ' "$env_json"; show_plain gh api --method PUT "$api/environments/$environment" --input -
  if [[ $mode != print ]]; then
    printf '%s' "$env_json" | gh api --method PUT "$api/environments/$environment" --input - > "$tmp/environment-put.json"
  fi
  capture "$tmp/branches.json" gh api "$api/environments/$environment/deployment-branch-policies?per_page=100"
  run jq -e '.total_count == (.branch_policies | length) and .total_count <= 1 and all(.branch_policies[]; .name == "main" and .type == "branch")' "$tmp/branches.json"
  if [[ $mode != print ]]; then count=$(jq -r '.total_count' "$tmp/branches.json"); fi
  if [[ $mode == print || $count == 0 ]]; then
    notice 'Only if no branch policy exists:'
    run gh api --method POST "$api/environments/$environment/deployment-branch-policies" -f name=main -f type=branch
  fi
  environment_readback "$environment"
}

environment_readback() {
  local environment=$1
  capture "$tmp/environment.json" gh api "$api/environments/$environment"
  run jq -e --arg e "$environment" '.name == $e' "$tmp/environment.json"
  capture "$tmp/branches.json" gh api "$api/environments/$environment/deployment-branch-policies?per_page=100"
  if ! run python3 "$checker" environment "$tmp/environment.json" "$tmp/branches.json"; then
    echo "$environment environment is unsafe. Disable administrator bypass in GitHub environment settings, then rerun." >&2
    return 1
  fi
}

# Obtain a short-lived token without printing or passing it in a process argument.
# curl receives its Authorization header through a file descriptor, never a file.
# The print-only commands intentionally contain literal shell variables.
# shellcheck disable=SC2016
firebase_get() {
  if [[ $mode == print ]]; then
    echo '# token=$(gcloud auth print-access-token)'
    printf '# curl --silent --show-error --config <(printf '\''header = "Authorization: Bearer %%s"\\nheader = "x-goog-user-project: %%s"\\n'\'' "$token" "$project") --output %q --write-out '\''%%{http_code}'\'' %q\n' "$tmp/firebase.json" "https://firebase.googleapis.com/v1beta1/projects/$project"
    return 0
  fi
  local token status
  token=$(gcloud auth print-access-token)
  [[ -n $token ]] || { echo 'failed to obtain Firebase access token' >&2; return 1; }
  status=$(curl --silent --show-error --config <(printf 'header = "Authorization: Bearer %s"\nheader = "x-goog-user-project: %s"\n' "$token" "$project") --output "$tmp/firebase.json" --write-out '%{http_code}' "https://firebase.googleapis.com/v1beta1/projects/$project")
  unset token
  printf '%s\n' "$status" > "$tmp/firebase-status"
}
# The print-only commands intentionally contain literal shell variables.
# shellcheck disable=SC2016
firebase_add_if_missing() {
  firebase_get
  if [[ $mode == print ]]; then
    notice 'Only for HTTP 404, add Firebase and poll the returned operation; all other non-200 responses fail.'
    echo '# token=$(gcloud auth print-access-token)'
    printf '# curl --silent --show-error --config <(printf '\''header = "Authorization: Bearer %%s"\\nheader = "x-goog-user-project: %%s"\\nheader = "Content-Type: application/json"\\n'\'' "$token" "$project") --request POST --data '\''{}'\'' --output %q --write-out '\''%%{http_code}'\'' %q\n' "$tmp/firebase-operation.json" "https://firebase.googleapis.com/v1beta1/projects/$project:addFirebase"
    printf '# operation=$(jq -er %q %q)\n' '.name | select(type == "string" and test("^operations/[A-Za-z0-9_-]+$"))' "$tmp/firebase-operation.json"
    echo '# Repeat this operation read until done; fail on an operation error:'
    printf '# curl --silent --show-error --config <(printf '\''header = "Authorization: Bearer %%s"\\nheader = "x-goog-user-project: %%s"\\n'\'' "$token" "$project") --output %q --write-out %%{http_code} "https://firebase.googleapis.com/v1beta1/$operation"\n' "$tmp/firebase-poll.json"
    return 0
  fi
  local status token operation url attempt completed
  status=$(<"$tmp/firebase-status")
  if [[ $status == 200 ]]; then
    jq -e --arg p "$project" '.projectId == $p' "$tmp/firebase.json" >/dev/null
    return
  fi
  [[ $status == 404 ]] || { echo "Firebase lookup failed with HTTP $status" >&2; return 1; }
  token=$(gcloud auth print-access-token)
  [[ -n $token ]] || return 1
  status=$(curl --silent --show-error --config <(printf 'header = "Authorization: Bearer %s"\nheader = "x-goog-user-project: %s"\nheader = "Content-Type: application/json"\n' "$token" "$project") --request POST --data '{}' --output "$tmp/firebase-operation.json" --write-out '%{http_code}' "https://firebase.googleapis.com/v1beta1/projects/$project:addFirebase")
  [[ $status == 200 ]] || { echo "Firebase initialization failed with HTTP $status" >&2; return 1; }
  operation=$(jq -er '.name | select(type == "string" and test("^operations/[A-Za-z0-9_-]+$"))' "$tmp/firebase-operation.json")
  url=https://firebase.googleapis.com/v1beta1/$operation
  completed=false
  for attempt in {1..60}; do
    status=$(curl --silent --show-error --config <(printf 'header = "Authorization: Bearer %s"\nheader = "x-goog-user-project: %s"\n' "$token" "$project") --output "$tmp/firebase-poll.json" --write-out '%{http_code}' "$url")
    [[ $status == 200 ]] || { echo "Firebase operation lookup failed with HTTP $status" >&2; return 1; }
    jq -e '.error == null' "$tmp/firebase-poll.json" >/dev/null || { echo 'Firebase operation reported an error' >&2; return 1; }
    if jq -e '.done == true and (.response | type) == "object"' "$tmp/firebase-poll.json" >/dev/null; then completed=true; break; fi
    sleep 5
  done
  unset token
  [[ $completed == true ]] || { echo 'Firebase operation did not finish' >&2; return 1; }
}


setup_cloud() {
  local apis=(artifactregistry.googleapis.com cloudresourcemanager.googleapis.com cloudscheduler.googleapis.com firebase.googleapis.com firebasehosting.googleapis.com firebaserules.googleapis.com firestore.googleapis.com iam.googleapis.com iamcredentials.googleapis.com logging.googleapis.com orgpolicy.googleapis.com run.googleapis.com secretmanager.googleapis.com serviceusage.googleapis.com sts.googleapis.com)
  run gcloud services enable "${apis[@]}" --project="$project" --quiet
  check_cloud_trust preflight
  firebase_add_if_missing

  configure_environment production-bootstrap
  configure_environment production

  list_accounts
  local ident email present role member root
  for ident in bootstrap-apply deploy-apply plan run; do
    email=stoop-metrics-$ident@$project.iam.gserviceaccount.com
    present=false
    if [[ $mode != print ]]; then present=$(jq -r --arg e "$email" 'any(.[]; .email == $e)' "$tmp/accounts.json"); fi
    if [[ $mode == print || $present == false ]]; then
      notice "Only if $ident is absent:"
      run gcloud iam service-accounts create "stoop-metrics-$ident" --project="$project" --display-name="Stoop metrics $ident" --quiet
    fi
    if [[ $mode == print || $present == true ]]; then
      run jq -e --arg e "$email" 'any(.[]; .email == $e and (.disabled // false) == false)' "$tmp/accounts.json"
    fi
  done

  capture "$tmp/roles.json" gcloud iam roles list --project="$project" --show-deleted --format=json
  run jq -e 'type == "array" and all(.[]; (.name | type) == "string") and ([.[].name] | length == (unique | length))' "$tmp/roles.json"
  present=false
  if [[ $mode != print ]]; then present=$(jq -r --arg r "projects/$project/roles/stoopMetricsProofReader" --arg alt "projects/$number/roles/stoopMetricsProofReader" 'any(.[]; .name == $r or .name == $alt)' "$tmp/roles.json"); fi
  if [[ $mode == print || $present == false ]]; then
    notice 'Only if the custom role is absent:'
    run gcloud iam roles create stoopMetricsProofReader --project="$project" --title='Stoop metrics proof reader' --permissions="$proof_permissions" --stage=GA --quiet
  fi
  if [[ $mode == print || $present == true ]]; then
    notice 'Only if the custom role exists: require the exact reviewed definition, never update it.'
    capture "$tmp/role.json" gcloud iam roles describe stoopMetricsProofReader --project="$project" --format=json
    run python3 "$checker" proof-role --project-id "$project" --project-number "$number" "$tmp/role.json"
  fi

  capture "$tmp/secrets.json" gcloud secrets list --project="$project" --format=json
  run jq -e 'type == "array" and all(.[]; (.name | type) == "string") and ([.[].name] | length == (unique | length))' "$tmp/secrets.json"
  present=false
  if [[ $mode != print ]]; then present=$(jq -r --arg n "projects/$number/secrets/stoop-metrics-pkey" --arg alt "projects/$project/secrets/stoop-metrics-pkey" 'any(.[]; .name == $n or .name == $alt)' "$tmp/secrets.json"); fi
  if [[ $mode == print || $present == false ]]; then
    notice 'Only if the secret container is absent; no payload is created here:'
    run gcloud secrets create stoop-metrics-pkey --project="$project" --replication-policy=automatic --quiet
  fi
  capture "$tmp/secret.json" gcloud secrets describe stoop-metrics-pkey --project="$project" --format=json
  run jq -e '.replication.automatic != null' "$tmp/secret.json"
  capture "$tmp/versions.json" gcloud secrets versions list stoop-metrics-pkey --project="$project" --format=json
  run jq -e --arg n "projects/$number/secrets/stoop-metrics-pkey/versions/1" 'type == "array" and all(.[]; .name == $n)' "$tmp/versions.json"

  list_pools
  present=false
  if [[ $mode != print ]]; then present=$(jq -r --arg n "$pool_resource" 'any(.[]; .name == $n)' "$tmp/pools.json"); fi
  if [[ $mode == print || $present == false ]]; then
    notice 'Only if the pool is absent:'
    run gcloud iam workload-identity-pools create "$pool" --project="$project" --location=global --display-name='Stoop GitHub' --quiet
  fi
  list_providers
  local mapping condition provider_present=false
  mapping="^~^google.subject=assertion.sub~attribute.stoop_identity=assertion.sub == 'repo:jwaldrip@43164/stoop@1461965814:environment:production-bootstrap' && assertion.job_workflow_ref == 'jwaldrip/stoop/.github/workflows/collector-deploy.yml@refs/heads/main' ? 'bootstrap-apply' : assertion.sub == 'repo:jwaldrip@43164/stoop@1461965814:environment:production' && assertion.job_workflow_ref == 'jwaldrip/stoop/.github/workflows/collector-deploy.yml@refs/heads/main' ? 'deploy-apply' : assertion.sub == 'repo:jwaldrip@43164/stoop@1461965814:ref:refs/heads/main' && assertion.job_workflow_ref == 'jwaldrip/stoop/.github/workflows/collector-deploy.yml@refs/heads/main' ? 'plan' : 'none'"
  condition="assertion.repository_id == '1461965814' && assertion.repository_owner_id == '43164' && assertion.event_name == 'push' && assertion.ref == 'refs/heads/main' && assertion.workflow_ref == 'jwaldrip/stoop/.github/workflows/collector.yml@refs/heads/main' && attribute.stoop_identity != 'none'"
  if [[ $mode != print ]]; then provider_present=$(jq -r 'length == 1' "$tmp/providers.json"); fi
  if [[ $mode == print || $provider_present == false ]]; then
    notice 'Only if the provider is absent; omitted audiences select the default audience:'
    run gcloud iam workload-identity-pools providers create-oidc "$provider" --project="$project" --location=global --workload-identity-pool="$pool" --issuer-uri=https://token.actions.githubusercontent.com "--attribute-mapping=$mapping" "--attribute-condition=$condition" --quiet
  fi
  # This re-reads the full provider and every effective binding before any grant.
  check_cloud_trust preflight

  for role in roles/artifactregistry.admin roles/datastore.owner roles/firebasehosting.admin roles/firebaserules.admin roles/logging.configWriter roles/serviceusage.serviceUsageConsumer; do
    retry gcloud projects add-iam-policy-binding "$project" --member="serviceAccount:$bootstrap_apply" --role="$role" --condition=None --quiet
  done
  for role in roles/run.admin roles/cloudscheduler.admin roles/datastore.indexAdmin roles/artifactregistry.writer roles/firebasehosting.admin roles/serviceusage.serviceUsageConsumer; do
    retry gcloud projects add-iam-policy-binding "$project" --member="serviceAccount:$deploy_apply" --role="$role" --condition=None --quiet
  done
  for role in roles/run.viewer roles/logging.viewer roles/firebaserules.viewer roles/iam.workloadIdentityPoolViewer roles/firebasehosting.viewer "projects/$project/roles/stoopMetricsProofReader"; do
    retry gcloud projects add-iam-policy-binding "$project" --member="serviceAccount:$plan" --role="$role" --condition=None --quiet
  done
  retry gcloud projects add-iam-policy-binding "$project" --member="serviceAccount:$runtime" --role=roles/datastore.user "--condition=expression=resource.name=='projects/$project/databases/(default)',title=stoop-metrics-collector-database" --quiet
  retry gcloud iam service-accounts add-iam-policy-binding "$runtime" --project="$project" --member="serviceAccount:$deploy_apply" --role=roles/iam.serviceAccountUser --condition=None --quiet
  retry gcloud secrets add-iam-policy-binding stoop-metrics-pkey --project="$project" --member="serviceAccount:$bootstrap_apply" --role=roles/secretmanager.secretVersionAdder --condition=None --quiet
  retry gcloud secrets add-iam-policy-binding stoop-metrics-pkey --project="$project" --member="serviceAccount:$bootstrap_apply" --role=roles/secretmanager.viewer --condition=None --quiet
  retry gcloud secrets add-iam-policy-binding stoop-metrics-pkey --project="$project" --member="serviceAccount:$runtime" --role=roles/secretmanager.secretAccessor --condition=None --quiet
  for ident in bootstrap-apply deploy-apply; do
    email=stoop-metrics-$ident@$project.iam.gserviceaccount.com
    retry gcloud storage buckets add-iam-policy-binding "gs://$bucket" --member="serviceAccount:$email" --role=roles/storage.legacyBucketReader --condition=None --quiet
  done
  for root in bootstrap runtime; do
    if [[ $root == bootstrap ]]; then email=$bootstrap_apply; else email=$deploy_apply; fi
    retry gcloud storage buckets add-iam-policy-binding "gs://$bucket" --member="serviceAccount:$email" --role=roles/storage.objectUser "--condition=expression=resource.name.startsWith('projects/_/buckets/$bucket/objects/collector/$root/'),title=stoop-metrics-$root-state" --quiet
    retry gcloud storage buckets add-iam-policy-binding "gs://$bucket" --member="serviceAccount:$plan" --role=roles/storage.objectViewer "--condition=expression=resource.name=='projects/_/buckets/$bucket/objects/collector/$root/default.tfstate',title=stoop-metrics-$root-plan-state" --quiet
  done
  # WIF binding commands are last; existing bindings can remain usable on reruns.
  for ident in bootstrap-apply deploy-apply plan; do
    email=stoop-metrics-$ident@$project.iam.gserviceaccount.com
    member=principalSet://iam.googleapis.com/$pool_resource/attribute.stoop_identity/$ident
    retry gcloud iam service-accounts add-iam-policy-binding "$email" --project="$project" --member="$member" --role=roles/iam.workloadIdentityUser --condition=None --quiet
  done
}

set_variables() {
  # GitHub has no create-only secret operation. An exclusive owner session is
  # required; this last read does not make the subsequent set atomic.
  check_owner_secret absent
  if [[ $mode == print ]]; then
    echo '# printf %s "$owner_sha256" | gh secret set METRICS_OWNER_PRINCIPAL_SHA256 --repo jwaldrip/stoop'
  else
    printf '%s' "$owner_sha256" | gh secret set METRICS_OWNER_PRINCIPAL_SHA256 --repo "$repo"
  fi
  run gh variable set METRICS_GCP_PROJECT --repo "$repo" --body "$project"
  run gh variable set METRICS_GCP_PROJECT_NUMBER --repo "$repo" --body "$number"
  run gh variable set METRICS_WIF_PROVIDER --repo "$repo" --body "$provider_resource"
  run gh variable set METRICS_TF_STATE_BUCKET --repo "$repo" --body "$bucket"
}

verify_all() {
  environment_readback production-bootstrap
  environment_readback production
  check_variables verify
  check_owner_secret present
  capture "$tmp/services.json" gcloud services list --enabled --project="$project" --format=json
  run jq -e '[.[].config.name] as $s | ["artifactregistry.googleapis.com","cloudresourcemanager.googleapis.com","cloudscheduler.googleapis.com","firebase.googleapis.com","firebasehosting.googleapis.com","firebaserules.googleapis.com","firestore.googleapis.com","iam.googleapis.com","iamcredentials.googleapis.com","logging.googleapis.com","orgpolicy.googleapis.com","run.googleapis.com","secretmanager.googleapis.com","serviceusage.googleapis.com","sts.googleapis.com"] | all(.[]; . as $x | $s | index($x) != null)' "$tmp/services.json"
  firebase_get
  if [[ $mode != print ]]; then
    if [[ $(<"$tmp/firebase-status") != 200 ]] || ! jq -e --arg p "$project" '.projectId == $p' "$tmp/firebase.json" >/dev/null; then
      echo 'Firebase project verification failed' >&2
      return 1
    fi
  fi
  check_cloud_trust gcp
  capture "$tmp/secret.json" gcloud secrets describe stoop-metrics-pkey --project="$project" --format=json
  run jq -e '.replication.automatic != null' "$tmp/secret.json"
  capture "$tmp/versions.json" gcloud secrets versions list stoop-metrics-pkey --project="$project" --format=json
  run jq -e --arg n "projects/$number/secrets/stoop-metrics-pkey/versions/1" 'type == "array" and all(.[]; .name == $n)' "$tmp/versions.json"
}

if [[ $mode == apply || $mode == print ]]; then
  setup_cloud
  set_variables
fi
verify_all
if [[ $mode != print ]]; then
  echo 'The owner secret exists, but its value cannot be read back or compared with the active account.'
  echo 'Owner setup checks completed; collector workflow activation remains a separate approval.'
fi

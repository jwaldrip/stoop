#!/usr/bin/env bash
set +x
# Owner-operated setup. The CI workflows remain disabled until separately approved.
set -euo pipefail

if [[ $# != 4 || ! $1 =~ ^(print|apply|verify)$ ]]; then
  echo 'usage: owner-setup.sh {print|apply|verify} PROJECT_ID PROJECT_NUMBER STATE_BUCKET' >&2
  exit 2
fi
mode=$1 project=$2 number=$3 bucket=$4
[[ $project =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ && $number =~ ^[0-9]+$ && $bucket =~ ^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$ && $bucket != *..* ]] || { echo 'invalid project, project number or bucket' >&2; exit 2; }
script_dir=$(cd -- "${0%/*}" && pwd -P)
checker=$script_dir/check-trust.py
repo=jwaldrip/stoop
api=repos/$repo
pool=stoop-github
provider=stoop-main
pool_resource=projects/$number/locations/global/workloadIdentityPools/$pool
provider_resource=$pool_resource/providers/$provider
apply=stoop-metrics-apply@$project.iam.gserviceaccount.com
plan=stoop-metrics-plan@$project.iam.gserviceaccount.com
runtime=stoop-metrics-run@$project.iam.gserviceaccount.com
proof_permissions='artifactregistry.repositories.get,cloudscheduler.jobs.get,datastore.databases.getMetadata,datastore.indexes.get,datastore.indexes.list,datastore.schemas.get,datastore.schemas.list,firebase.projects.get,iam.roles.get,iam.serviceAccountKeys.list,iam.serviceAccounts.getIamPolicy,iam.serviceAccounts.list,resourcemanager.projects.get,resourcemanager.projects.getIamPolicy,secretmanager.secrets.get,secretmanager.secrets.getIamPolicy,secretmanager.versions.get,serviceusage.services.use,storage.buckets.get,storage.buckets.getIamPolicy'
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
    if "$@"; then return 0; fi
    [[ $attempt == 6 ]] && break
    sleep 10
  done
  echo 'IAM operation failed after six attempts' >&2
  return 1
}
notice() { printf '# %s\n' "$*"; }

if [[ $mode == print ]]; then
  notice 'REVIEW ONLY: the commented operations include mutually exclusive create and update branches.'
  notice 'After review, copy only this one invocation (without the leading comment) to perform the idempotent setup:'
  show "$script_dir/owner-setup.sh" apply "$project" "$number" "$bucket"
  notice 'Do not execute the remaining operations as a batch.'
fi

# print creates no files and invokes neither authentication nor remote APIs.
run mkdir -m 700 "$tmp"
if [[ $mode != print ]]; then trap 'rm -rf -- "$tmp"' EXIT; fi

capture "$tmp/project.json" gcloud projects describe "$project" --format=json
run jq -e --arg p "$project" --arg n "$number" '.projectId == $p and (.projectNumber | tostring) == $n' "$tmp/project.json"
capture "$tmp/oidc.json" gh api "$api/actions/oidc/customization/sub"
run jq -e '.use_default == true and .use_immutable_subject == true and .sub_claim_prefix == "repo:jwaldrip@43164/stoop@1461965814"' "$tmp/oidc.json"
capture "$tmp/bucket.json" gcloud storage buckets describe "gs://$bucket" --raw --format=json
run jq -e '.iamConfiguration.uniformBucketLevelAccess.enabled == true and .iamConfiguration.publicAccessPrevention == "enforced" and .versioning.enabled == true' "$tmp/bucket.json"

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
  local environment=$1 present=false count=0
  capture "$tmp/environments.json" gh api "$api/environments?per_page=100"
  run jq -e '.total_count == (.environments | length) and all(.environments[]; (.name | type) == "string") and ([.environments[].name] | length == (unique | length))' "$tmp/environments.json"
  if [[ $mode != print ]]; then present=$(jq -r --arg e "$environment" '[.environments[] | select(.name == $e)] | length == 1' "$tmp/environments.json"); fi
  if [[ $mode == print || $present == true ]]; then
    notice "Existing $environment environment: inspect branch rules before updating."
    capture "$tmp/environment-before.json" gh api "$api/environments/$environment"
    run jq -e --arg e "$environment" '.name == $e and (.deployment_branch_policy == null or (.deployment_branch_policy.custom_branch_policies == true and .deployment_branch_policy.protected_branches == false)) and all(.protection_rules[]?; .type == "branch_policy" or (.type == "wait_timer" and .wait_timer == 0) or (.type == "required_reviewers" and .prevent_self_review == false and (.reviewers | length) == 1 and .reviewers[0].type == "User" and .reviewers[0].reviewer.id == 43164))' "$tmp/environment-before.json"
    if [[ $mode == print ]]; then notice 'The following branch policy lookup applies if custom branch policies are enabled.'; fi
    if [[ $mode == print ]] || jq -e '.deployment_branch_policy.custom_branch_policies == true' "$tmp/environment-before.json" >/dev/null; then
      capture "$tmp/branches-before.json" gh api "$api/environments/$environment/deployment-branch-policies?per_page=100"
      run jq -e '.total_count == (.branch_policies | length) and all(.branch_policies[]; .name == "main" and .type == "branch") and .total_count <= 1' "$tmp/branches-before.json"
    fi
  fi
  notice "Create or update the $environment environment."
  local env_json='{"wait_timer":0,"prevent_self_review":false,"reviewers":[{"type":"User","id":43164}],"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true},"can_admins_bypass":false}'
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
    printf '# curl --silent --show-error --config <(printf '\''header = "Authorization: Bearer %%s"\\n'\'' "$token") --output %q --write-out '\''%%{http_code}'\'' %q\n' "$tmp/firebase.json" "https://firebase.googleapis.com/v1beta1/projects/$project"
    return 0
  fi
  local token status
  token=$(gcloud auth print-access-token)
  [[ -n $token ]] || { echo 'failed to obtain Firebase access token' >&2; return 1; }
  status=$(curl --silent --show-error --config <(printf 'header = "Authorization: Bearer %s"\n' "$token") --output "$tmp/firebase.json" --write-out '%{http_code}' "https://firebase.googleapis.com/v1beta1/projects/$project")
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
    printf '# curl --silent --show-error --config <(printf '\''header = "Authorization: Bearer %%s"\\nheader = "Content-Type: application/json"\\n'\'' "$token") --request POST --data '\''{}'\'' --output %q --write-out '\''%%{http_code}'\'' %q\n' "$tmp/firebase-operation.json" "https://firebase.googleapis.com/v1beta1/projects/$project:addFirebase"
    printf '# operation=$(jq -er %q %q)\n' '.name | select(type == "string" and test("^operations/[A-Za-z0-9_-]+$"))' "$tmp/firebase-operation.json"
    echo '# Repeat this operation read until done; fail on an operation error:'
    printf '# curl --silent --show-error --config <(printf '\''header = "Authorization: Bearer %%s"\\n'\'' "$token") --output %q --write-out %%{http_code} "https://firebase.googleapis.com/v1beta1/$operation"\n' "$tmp/firebase-poll.json"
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
  status=$(curl --silent --show-error --config <(printf 'header = "Authorization: Bearer %s"\nheader = "Content-Type: application/json"\n' "$token") --request POST --data '{}' --output "$tmp/firebase-operation.json" --write-out '%{http_code}' "https://firebase.googleapis.com/v1beta1/projects/$project:addFirebase")
  [[ $status == 200 ]] || { echo "Firebase initialization failed with HTTP $status" >&2; return 1; }
  operation=$(jq -er '.name | select(type == "string" and test("^operations/[A-Za-z0-9_-]+$"))' "$tmp/firebase-operation.json")
  url=https://firebase.googleapis.com/v1beta1/$operation
  completed=false
  for attempt in {1..60}; do
    status=$(curl --silent --show-error --config <(printf 'header = "Authorization: Bearer %s"\n' "$token") --output "$tmp/firebase-poll.json" --write-out '%{http_code}' "$url")
    [[ $status == 200 ]] || { echo "Firebase operation lookup failed with HTTP $status" >&2; return 1; }
    jq -e '.error == null' "$tmp/firebase-poll.json" >/dev/null || { echo 'Firebase operation reported an error' >&2; return 1; }
    if jq -e '.done == true and (.response | type) == "object"' "$tmp/firebase-poll.json" >/dev/null; then completed=true; break; fi
    sleep 5
  done
  unset token
  [[ $completed == true ]] || { echo 'Firebase operation did not finish' >&2; return 1; }
}

# The print-only commands intentionally contain literal shell variables.
# shellcheck disable=SC2016
collect_iam() {
  local command=$1 ident email keyfile i=0
  local trust_args=("$command" --project-id "$project" --project-number "$number")
  if [[ $command == gcp ]]; then
    trust_args+=(--pool "$tmp/pool.json" --providers "$tmp/providers.json" --provider "$tmp/provider.json")
  fi
  for ident in apply plan run; do
    email=stoop-metrics-$ident@$project.iam.gserviceaccount.com
    capture "$tmp/$ident-policy.json" gcloud iam service-accounts get-iam-policy "$email" --project="$project" --format=json
    trust_args+=(--service-account "$ident=$tmp/$ident-policy.json")
  done
  capture "$tmp/project-policy.json" gcloud projects get-iam-policy "$project" --format=json
  capture "$tmp/secret-policy.json" gcloud secrets get-iam-policy stoop-metrics-pkey --project="$project" --format=json
  capture "$tmp/bucket-policy.json" gcloud storage buckets get-iam-policy "gs://$bucket" --format=json
  list_accounts
  trust_args+=(--project-policy "$tmp/project-policy.json" --secret-policy "$tmp/secret-policy.json" --bucket "$bucket" --bucket-policy "$tmp/bucket-policy.json" --service-accounts-list "$tmp/accounts.json")
  if [[ $mode == print ]]; then
    notice 'The following loop reads keys for every listed account and adds each file to the checker.'
    printf '# trust_args=('; printf '%q ' "${trust_args[@]}"; printf ')\n'
    printf '# i=0\n'
    printf '# while IFS= read -r email; do\n'
    printf '#   keyfile=%q/keys-$i.json\n' "$tmp"
    printf '#   gcloud iam service-accounts keys list --iam-account="$email" --project=%q --managed-by=user --format=json > "$keyfile"\n' "$project"
    printf '#   trust_args+=(--keys "$email=$keyfile")\n'
    printf '#   i=$((i+1))\n'
    printf '# done < <(jq -r %q %q)\n' '.[].email' "$tmp/accounts.json"
    printf '# python3 %q "${trust_args[@]}"\n' "$checker"
  else
    while IFS= read -r email; do
      [[ $email =~ ^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+$ ]] || { echo 'invalid service account email in inventory' >&2; return 1; }
      keyfile=$tmp/keys-$i.json
      capture "$keyfile" gcloud iam service-accounts keys list --iam-account="$email" --project="$project" --managed-by=user --format=json
      trust_args+=(--keys "$email=$keyfile")
      i=$((i+1))
    done < <(jq -r '.[].email' "$tmp/accounts.json")
    run python3 "$checker" "${trust_args[@]}"
  fi
}

check_ancestors() {
  capture "$tmp/ancestors.json" gcloud projects get-ancestors-iam-policy "$project" --format=json
  run python3 "$checker" ancestors --project-id "$project" --project-number "$number" "$tmp/ancestors.json"
}

setup_cloud() {
  local apis=(artifactregistry.googleapis.com cloudresourcemanager.googleapis.com cloudscheduler.googleapis.com firebase.googleapis.com firebasehosting.googleapis.com firebaserules.googleapis.com firestore.googleapis.com iam.googleapis.com iamcredentials.googleapis.com logging.googleapis.com run.googleapis.com secretmanager.googleapis.com serviceusage.googleapis.com sts.googleapis.com)
  run gcloud services enable "${apis[@]}" --project="$project" --quiet
  firebase_add_if_missing

  list_accounts
  local ident email present
  for ident in apply plan run; do
    email=stoop-metrics-$ident@$project.iam.gserviceaccount.com
    present=false
    if [[ $mode != print ]]; then present=$(jq -r --arg e "$email" '[.[] | select(.email == $e)] | length == 1' "$tmp/accounts.json"); fi
    if [[ $mode == print || $present == false ]]; then
      notice "Only if $email is absent:"
      run gcloud iam service-accounts create "stoop-metrics-$ident" --project="$project" --display-name="Stoop metrics $ident" --quiet
    fi
    if [[ $mode == print || $present == true ]]; then
      notice "Only if $email exists, require it to be enabled:"
      run jq -e --arg e "$email" 'any(.[]; .email == $e and (.disabled // false) == false)' "$tmp/accounts.json"
    fi
  done

  capture "$tmp/roles.json" gcloud iam roles list --project="$project" --show-deleted --format=json
  run jq -e 'type == "array" and all(.[]; (.name | type) == "string")' "$tmp/roles.json"
  present=false
  if [[ $mode != print ]]; then
    present=$(jq -r --arg r "projects/$project/roles/stoopMetricsProofReader" '[.[] | select(.name == $r)] | length == 1' "$tmp/roles.json")
    jq -e --arg r "projects/$project/roles/stoopMetricsProofReader" 'all(.[] | select(.name == $r); .deleted != true and .stage != "DELETED")' "$tmp/roles.json" >/dev/null
  fi
  if [[ $mode == print || $present == false ]]; then
    notice 'Only if the custom role is absent:'
    run gcloud iam roles create stoopMetricsProofReader --project="$project" --title='Stoop metrics proof reader' --permissions="$proof_permissions" --stage=GA --quiet
  fi
  if [[ $mode == print || $present == true ]]; then
    notice 'Only if the custom role already exists:'
    run gcloud iam roles update stoopMetricsProofReader --project="$project" --title='Stoop metrics proof reader' --permissions="$proof_permissions" --stage=GA --quiet
  fi

  capture "$tmp/secrets.json" gcloud secrets list --project="$project" --format=json
  run jq -e 'type == "array" and all(.[]; (.name | type) == "string")' "$tmp/secrets.json"
  present=false
  if [[ $mode != print ]]; then present=$(jq -r --arg n "projects/$number/secrets/stoop-metrics-pkey" '[.[] | select(.name == $n)] | length == 1' "$tmp/secrets.json"); fi
  if [[ $mode == print || $present == false ]]; then
    notice 'Only if the secret container is absent; no secret payload or version is created here:'
    run gcloud secrets create stoop-metrics-pkey --project="$project" --replication-policy=automatic --quiet
  fi
  capture "$tmp/secret.json" gcloud secrets describe stoop-metrics-pkey --project="$project" --format=json
  run jq -e '.replication.automatic != null' "$tmp/secret.json"
  capture "$tmp/versions.json" gcloud secrets versions list stoop-metrics-pkey --project="$project" --format=json
  run jq -e --arg n "projects/$number/secrets/stoop-metrics-pkey/versions/1" 'type == "array" and all(.[]; .name == $n)' "$tmp/versions.json"

  # Refuse unexpected authority before adding a grant or attaching WIF.
  list_pools
  local pool_present=false
  if [[ $mode != print ]]; then
    pool_present=$(jq -r --arg n "$pool_resource" '[.[] | select(.name == $n)] | length == 1' "$tmp/pools.json")
    jq -e --arg n "$pool_resource" 'all(.[] | select(.name == $n); .state == "ACTIVE" and (.disabled // false) == false)' "$tmp/pools.json" >/dev/null
  fi
  if [[ $mode == print || $pool_present == true ]]; then
    notice 'Only if the pool exists, require no other provider before any IAM grants:'
    list_providers
  fi
  check_ancestors
  collect_iam preflight-iam

  local role member
  for role in roles/artifactregistry.admin roles/datastore.owner roles/firebasehosting.admin roles/firebaserules.admin roles/logging.configWriter roles/serviceusage.serviceUsageConsumer roles/run.admin roles/cloudscheduler.admin roles/datastore.indexAdmin roles/artifactregistry.writer; do
    retry gcloud projects add-iam-policy-binding "$project" --member="serviceAccount:$apply" --role="$role" --condition=None --quiet
  done
  for role in roles/run.viewer roles/logging.viewer roles/firebaserules.viewer roles/iam.workloadIdentityPoolViewer roles/firebasehosting.viewer "projects/$project/roles/stoopMetricsProofReader"; do
    retry gcloud projects add-iam-policy-binding "$project" --member="serviceAccount:$plan" --role="$role" --condition=None --quiet
  done
  retry gcloud projects add-iam-policy-binding "$project" --member="serviceAccount:$runtime" --role=roles/datastore.user "--condition=expression=resource.name=='projects/$project/databases/(default)',title=stoop-metrics-collector-database" --quiet
  retry gcloud iam service-accounts add-iam-policy-binding "$runtime" --project="$project" --member="serviceAccount:$apply" --role=roles/iam.serviceAccountUser --condition=None --quiet

  retry gcloud secrets add-iam-policy-binding stoop-metrics-pkey --project="$project" --member="serviceAccount:$apply" --role=roles/secretmanager.secretVersionAdder --condition=None --quiet
  retry gcloud secrets add-iam-policy-binding stoop-metrics-pkey --project="$project" --member="serviceAccount:$apply" --role=roles/secretmanager.viewer --condition=None --quiet
  retry gcloud secrets add-iam-policy-binding stoop-metrics-pkey --project="$project" --member="serviceAccount:$runtime" --role=roles/secretmanager.secretAccessor --condition=None --quiet

  retry gcloud storage buckets add-iam-policy-binding "gs://$bucket" --member="serviceAccount:$apply" --role=roles/storage.legacyBucketReader --condition=None --quiet
  for root in bootstrap runtime; do
    retry gcloud storage buckets add-iam-policy-binding "gs://$bucket" --member="serviceAccount:$apply" --role=roles/storage.objectUser "--condition=expression=resource.name.startsWith('projects/_/buckets/$bucket/objects/collector/$root/'),title=stoop-metrics-$root-state" --quiet
    retry gcloud storage buckets add-iam-policy-binding "gs://$bucket" --member="serviceAccount:$plan" --role=roles/storage.objectViewer "--condition=expression=resource.name=='projects/_/buckets/$bucket/objects/collector/$root/default.tfstate',title=stoop-metrics-$root-plan-state" --quiet
  done

  list_pools
  present=false
  if [[ $mode != print ]]; then
    present=$(jq -r --arg n "$pool_resource" '[.[] | select(.name == $n)] | length == 1' "$tmp/pools.json")
    jq -e --arg n "$pool_resource" 'all(.[] | select(.name == $n); .state == "ACTIVE" and (.disabled // false) == false)' "$tmp/pools.json" >/dev/null
  fi
  if [[ $mode == print || $present == false ]]; then
    notice 'Only if the pool is absent:'
    run gcloud iam workload-identity-pools create "$pool" --project="$project" --location=global --display-name='Stoop GitHub' --quiet
  fi
  if [[ $mode == print || $present == true ]]; then
    notice 'For an existing pool, fail before any provider update if another provider exists.'
    list_providers
  fi
  if [[ $mode != print && $present == false ]]; then list_providers; fi
  local mapping condition provider_present=false
  mapping="^~^google.subject=assertion.sub~attribute.stoop_identity=assertion.sub == 'repo:jwaldrip@43164/stoop@1461965814:environment:production-bootstrap' && assertion.job_workflow_ref == 'jwaldrip/stoop/.github/workflows/collector-deploy.yml@refs/heads/main' ? 'apply' : assertion.sub == 'repo:jwaldrip@43164/stoop@1461965814:environment:production' && assertion.job_workflow_ref == 'jwaldrip/stoop/.github/workflows/collector-deploy.yml@refs/heads/main' ? 'apply' : assertion.sub == 'repo:jwaldrip@43164/stoop@1461965814:ref:refs/heads/main' && assertion.job_workflow_ref == 'jwaldrip/stoop/.github/workflows/collector-deploy.yml@refs/heads/main' ? 'plan' : 'none'"
  condition="assertion.repository_id == '1461965814' && assertion.repository_owner_id == '43164' && assertion.event_name == 'push' && assertion.ref == 'refs/heads/main' && assertion.workflow_ref == 'jwaldrip/stoop/.github/workflows/collector.yml@refs/heads/main' && attribute.stoop_identity != 'none'"
  if [[ $mode != print ]]; then provider_present=$(jq -r 'length == 1' "$tmp/providers.json"); fi
  if [[ $mode == print || $provider_present == false ]]; then
    notice 'Only if the provider is absent; the omitted audience flag selects the default audience:'
    run gcloud iam workload-identity-pools providers create-oidc "$provider" --project="$project" --location=global --workload-identity-pool="$pool" --issuer-uri=https://token.actions.githubusercontent.com "--attribute-mapping=$mapping" "--attribute-condition=$condition" --quiet
  fi
  if [[ $mode == print || $provider_present == true ]]; then
    notice 'Only if the provider already exists; the empty list restores the default audience:'
    run gcloud iam workload-identity-pools providers update-oidc "$provider" --project="$project" --location=global --workload-identity-pool="$pool" --issuer-uri=https://token.actions.githubusercontent.com --allowed-audiences= "--attribute-mapping=$mapping" "--attribute-condition=$condition" --quiet
  fi
  # Inspect the provider and pool before creating any workload-identity bindings.
  capture "$tmp/pool.json" gcloud iam workload-identity-pools describe "$pool" --project="$project" --location=global --format=json
  list_providers
  capture "$tmp/provider.json" gcloud iam workload-identity-pools providers describe "$provider" --project="$project" --location=global --workload-identity-pool="$pool" --format=json
  run python3 "$checker" provider --project-number "$number" --pool "$tmp/pool.json" --providers "$tmp/providers.json" --provider "$tmp/provider.json"
  for ident in apply plan; do
    email=stoop-metrics-$ident@$project.iam.gserviceaccount.com
    member=principalSet://iam.googleapis.com/$pool_resource/attribute.stoop_identity/$ident
    retry gcloud iam service-accounts add-iam-policy-binding "$email" --project="$project" --member="$member" --role=roles/iam.workloadIdentityUser --condition=None --quiet
  done
}

set_variables() {
  run gh variable set METRICS_GCP_PROJECT --repo "$repo" --body "$project"
  run gh variable set METRICS_GCP_PROJECT_NUMBER --repo "$repo" --body "$number"
  run gh variable set METRICS_WIF_PROVIDER --repo "$repo" --body "$provider_resource"
  run gh variable set METRICS_TF_STATE_BUCKET --repo "$repo" --body "$bucket"
  capture "$tmp/variables.json" gh api "$api/actions/variables?per_page=100"
  run jq -e '.total_count == (.variables | length)' "$tmp/variables.json"
  local old=false
  if [[ $mode != print ]]; then old=$(jq -r 'any(.variables[]; .name == "METRICS_DEPLOYER")' "$tmp/variables.json"); fi
  if [[ $mode == print || $old == true ]]; then
    notice 'Only if the obsolete METRICS_DEPLOYER variable exists:'
    run gh variable delete METRICS_DEPLOYER --repo "$repo"
  fi
}

verify_all() {
  environment_readback production-bootstrap
  environment_readback production
  capture "$tmp/variables.json" gh api "$api/actions/variables?per_page=100"
  run jq -e --arg p "$project" --arg n "$number" --arg w "$provider_resource" --arg b "$bucket" '.total_count == (.variables | length) and ([.variables[] | select(.name == "METRICS_GCP_PROJECT" and .value == $p)] | length) == 1 and ([.variables[] | select(.name == "METRICS_GCP_PROJECT_NUMBER" and .value == $n)] | length) == 1 and ([.variables[] | select(.name == "METRICS_WIF_PROVIDER" and .value == $w)] | length) == 1 and ([.variables[] | select(.name == "METRICS_TF_STATE_BUCKET" and .value == $b)] | length) == 1 and all(.variables[]; .name != "METRICS_DEPLOYER")' "$tmp/variables.json"
  capture "$tmp/services.json" gcloud services list --enabled --project="$project" --format=json
  run jq -e '[.[].config.name] as $s | ["artifactregistry.googleapis.com","cloudresourcemanager.googleapis.com","cloudscheduler.googleapis.com","firebase.googleapis.com","firebasehosting.googleapis.com","firebaserules.googleapis.com","firestore.googleapis.com","iam.googleapis.com","iamcredentials.googleapis.com","logging.googleapis.com","run.googleapis.com","secretmanager.googleapis.com","serviceusage.googleapis.com","sts.googleapis.com"] | all(.[]; . as $x | $s | index($x) != null)' "$tmp/services.json"
  firebase_get
  if [[ $mode != print ]]; then
    if [[ $(<"$tmp/firebase-status") != 200 ]] || ! jq -e --arg p "$project" '.projectId == $p' "$tmp/firebase.json" >/dev/null; then
      echo 'Firebase project verification failed' >&2
      return 1
    fi
  fi
  capture "$tmp/role.json" gcloud iam roles describe stoopMetricsProofReader --project="$project" --format=json
  run python3 "$checker" proof-role --project-id "$project" "$tmp/role.json"
  capture "$tmp/secret.json" gcloud secrets describe stoop-metrics-pkey --project="$project" --format=json
  run jq -e '.replication.automatic != null' "$tmp/secret.json"
  capture "$tmp/versions.json" gcloud secrets versions list stoop-metrics-pkey --project="$project" --format=json
  run jq -e --arg n "projects/$number/secrets/stoop-metrics-pkey/versions/1" 'type == "array" and all(.[]; .name == $n)' "$tmp/versions.json"
  list_pools
  capture "$tmp/pool.json" gcloud iam workload-identity-pools describe "$pool" --project="$project" --location=global --format=json
  list_providers
  capture "$tmp/provider.json" gcloud iam workload-identity-pools providers describe "$provider" --project="$project" --location=global --workload-identity-pool="$pool" --format=json
  collect_iam gcp
  check_ancestors
}

if [[ $mode == apply || $mode == print ]]; then
  configure_environment production-bootstrap
  configure_environment production
  setup_cloud
  set_variables
fi
verify_all
if [[ $mode != print ]]; then echo 'Owner setup verification completed; collector workflow activation remains a separate approval.'; fi

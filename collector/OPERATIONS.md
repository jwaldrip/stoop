# Collector operations

The collector deployment is dormant. Owner setup and a separate activation change are required before the workflow can create or deploy collector resources.

## Trust and approval

The workload identity provider accepts only push runs on `main` from repository ID `1461965814`, owned by account ID `43164`, through `.github/workflows/collector.yml` and the reusable `.github/workflows/collector-deploy.yml`. It maps the immutable subject to three accounts:

| Account | Use |
| --- | --- |
| `stoop-metrics-plan` | Read-only trust checks, Terraform previews and post-deploy proof |
| `stoop-metrics-apply` | Bootstrap and runtime Terraform applies, after the applicable environment approval |
| `stoop-metrics-run` | Cloud Run runtime, with access to the default Firestore database and PKEY secret |

This replaces the earlier four-account split: bootstrap and deploy authority now reside in the same apply account. Either protected environment can impersonate that account, so an approval for one job grants that job the combined authority. The apply identity can deploy code as the runtime identity and thereby access its data and secret. Independent security review is required before activation.

Both `production-bootstrap` and `production` require reviewer ID `43164`, prohibit administrator bypass and allow only `main`. These settings allow self-review and do not prove a different person approved a run. The pool must have exactly one active provider. The trust check rejects extra providers, signing keys, user-managed service account keys and unexpected grants at the scopes it examines; other resource grants and indirect group memberships require separate review.

The plan account has read-only cloud inspection, including logs, and access to only the two specified state objects. GCS backend initialization writes an empty state when one is absent, so the preview copies each remote state into a private local backend and uses no remote lock. State or resources can change between preview and apply. The runtime preview uses a sentinel image digest because the actual image does not exist until the protected deploy builds it. After approval, each apply job regenerates a locked plan, checks it and publishes its action counts. It refuses to apply if those counts differ from the preview. Matching counts do not compare all values: the runtime image digest necessarily differs, and matching counts do not constitute approval of the exact applied plan. Raw plans, state and Terraform logs remain on the runner and are removed at job exit.

## Owner setup runbook

**Do not run these commands during preparation.** Owner setup, activation, DNS changes and environment or variable changes require the separately authorized rollout. The following commands are for that rollout, from the reviewed repository revision. Use one Bash session with `gcloud`, `gh`, `jq`, `curl`, `python3` and permissions to administer the dedicated project, bucket and repository. Keep command output and the temporary directory private.

Stop on any failed command, inaccessible API, unexpected identity, extra provider, conflicting environment rule, existing secret version other than version 1, or trust-check failure. Do not treat an error as absence. Existing collector accounts or grants from the old four-account design need an independently reviewed migration; these commands do not revoke or delete them.

### 1. Check the project, bucket and immutable GitHub subject

```bash
set -euo pipefail
umask 077
project=stoop-metrics
number=423865385875
bucket=stoop-metrics-tfstate
repo=jwaldrip/stoop
api=repos/$repo
pool=stoop-github
provider=stoop-main
pool_resource=projects/$number/locations/global/workloadIdentityPools/$pool
provider_resource=$pool_resource/providers/$provider
apply=stoop-metrics-apply@$project.iam.gserviceaccount.com
plan=stoop-metrics-plan@$project.iam.gserviceaccount.com
runtime=stoop-metrics-run@$project.iam.gserviceaccount.com
tmp=$(mktemp -d "${TMPDIR:-/tmp}/stoop-metrics-owner.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
gcloud projects describe "$project" --format=json > "$tmp/project.json"
jq -e --arg p "$project" --arg n "$number" '.projectId == $p and (.projectNumber | tostring) == $n' "$tmp/project.json"
gh api "$api/actions/oidc/customization/sub" > "$tmp/oidc.json"
jq -e '.use_default == true and .use_immutable_subject == true and .sub_claim_prefix == "repo:jwaldrip@43164/stoop@1461965814"' "$tmp/oidc.json"
gcloud storage buckets describe "gs://$bucket" --raw --format=json > "$tmp/bucket.json"
jq -e '.iamConfiguration.uniformBucketLevelAccess.enabled == true and .iamConfiguration.publicAccessPrevention == "enforced" and .versioning.enabled == true' "$tmp/bucket.json"
```

The bucket must already exist with these controls. Stop if the bucket or project does not match; do not create a replacement based on a failed lookup.

### 2. Protect both GitHub environments

Inspect existing protections before changing them. The following stops instead of overwriting an unrelated reviewer, timer, custom protection or branch rule.

```bash
gh api "$api/environments?per_page=100" > "$tmp/environments.json"
jq -e '.total_count == (.environments | length) and all(.environments[]; (.name | type) == "string") and ([.environments[].name] | length == (unique | length))' "$tmp/environments.json"
for environment in production-bootstrap production; do
  if jq -e --arg e "$environment" 'any(.environments[]; .name == $e)' "$tmp/environments.json" >/dev/null; then
    gh api "$api/environments/$environment" > "$tmp/environment-before.json"
    jq -e --arg e "$environment" '.name == $e and (.deployment_branch_policy == null or (.deployment_branch_policy.custom_branch_policies == true and .deployment_branch_policy.protected_branches == false)) and all(.protection_rules[]?; .type == "branch_policy" or (.type == "wait_timer" and .wait_timer == 0) or (.type == "required_reviewers" and .prevent_self_review == false and (.reviewers | length) == 1 and .reviewers[0].type == "User" and .reviewers[0].reviewer.id == 43164))' "$tmp/environment-before.json"
    if jq -e '.deployment_branch_policy.custom_branch_policies == true' "$tmp/environment-before.json" >/dev/null; then
      gh api "$api/environments/$environment/deployment-branch-policies?per_page=100" > "$tmp/branches.json"
      jq -e '.total_count == (.branch_policies | length) and .total_count <= 1 and all(.branch_policies[]; .name == "main" and .type == "branch")' "$tmp/branches.json"
    fi
  fi
  env_json='{"wait_timer":0,"prevent_self_review":false,"reviewers":[{"type":"User","id":43164}],"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true},"can_admins_bypass":false}'
  printf '%s' "$env_json" | gh api --method PUT "$api/environments/$environment" --input - > "$tmp/environment-put.json"
  gh api "$api/environments/$environment/deployment-branch-policies?per_page=100" > "$tmp/branches.json"
  jq -e '.total_count == (.branch_policies | length) and .total_count <= 1 and all(.branch_policies[]; .name == "main" and .type == "branch")' "$tmp/branches.json"
  if jq -e '.total_count == 0' "$tmp/branches.json" >/dev/null; then
    gh api --method POST "$api/environments/$environment/deployment-branch-policies" -f name=main -f type=branch
  fi
  gh api "$api/environments/$environment" > "$tmp/environment.json"
  gh api "$api/environments/$environment/deployment-branch-policies?per_page=100" > "$tmp/branches.json"
  python3 collector/terraform/check-trust.py environment "$tmp/environment.json" "$tmp/branches.json"
done
```

If GitHub does not retain `can_admins_bypass: false`, disable administrator bypass in each named environment's settings and repeat the readback. Stop until the checker passes.

### 3. Enable APIs and verify Firebase

```bash
gcloud services enable artifactregistry.googleapis.com cloudresourcemanager.googleapis.com cloudscheduler.googleapis.com firebase.googleapis.com firebasehosting.googleapis.com firebaserules.googleapis.com firestore.googleapis.com iam.googleapis.com iamcredentials.googleapis.com logging.googleapis.com run.googleapis.com secretmanager.googleapis.com serviceusage.googleapis.com sts.googleapis.com --project="$project" --quiet
token=$(gcloud auth print-access-token)
status=$(curl --silent --show-error --config <(printf 'header = "Authorization: Bearer %s"\n' "$token") --output "$tmp/firebase.json" --write-out '%{http_code}' "https://firebase.googleapis.com/v1beta1/projects/$project")
unset token
printf 'Firebase lookup HTTP %s\n' "$status"
```

For HTTP 200, require `jq -e --arg p "$project" '.projectId == $p' "$tmp/firebase.json"`. For HTTP 404 only, initialize Firebase and wait for its operation. Stop for every other status.

```bash
token=$(gcloud auth print-access-token)
status=$(curl --silent --show-error --config <(printf 'header = "Authorization: Bearer %s"\nheader = "Content-Type: application/json"\n' "$token") --request POST --data '{}' --output "$tmp/firebase-operation.json" --write-out '%{http_code}' "https://firebase.googleapis.com/v1beta1/projects/$project:addFirebase")
[[ "$status" == 200 ]]
operation=$(jq -er '.name | select(type == "string" and test("^operations/[A-Za-z0-9_-]+$"))' "$tmp/firebase-operation.json")
done=false
for attempt in {1..60}; do
  status=$(curl --silent --show-error --config <(printf 'header = "Authorization: Bearer %s"\n' "$token") --output "$tmp/firebase-poll.json" --write-out '%{http_code}' "https://firebase.googleapis.com/v1beta1/$operation")
  [[ "$status" == 200 ]]
  jq -e '.error == null' "$tmp/firebase-poll.json" >/dev/null
  if jq -e '.done == true and (.response | type) == "object"' "$tmp/firebase-poll.json" >/dev/null; then done=true; break; fi
  sleep 5
done
unset token
[[ "$done" == true ]]
```

### 4. Create or inspect the three identities, read-only role and secret container

```bash
gcloud iam service-accounts list --project="$project" --format=json > "$tmp/accounts.json"
jq -e 'type == "array" and all(.[]; (.email | type) == "string") and ([.[].email] | length == (unique | length))' "$tmp/accounts.json"
for ident in apply plan run; do
  email=stoop-metrics-$ident@$project.iam.gserviceaccount.com
  if jq -e --arg e "$email" 'any(.[]; .email == $e)' "$tmp/accounts.json" >/dev/null; then
    jq -e --arg e "$email" 'any(.[]; .email == $e and (.disabled // false) == false)' "$tmp/accounts.json"
  else
    gcloud iam service-accounts create "stoop-metrics-$ident" --project="$project" --display-name="Stoop metrics $ident" --quiet
  fi
done
proof_permissions='artifactregistry.repositories.get,cloudscheduler.jobs.get,datastore.databases.getMetadata,datastore.indexes.get,datastore.indexes.list,datastore.schemas.get,datastore.schemas.list,firebase.projects.get,iam.roles.get,iam.serviceAccountKeys.list,iam.serviceAccounts.getIamPolicy,iam.serviceAccounts.list,resourcemanager.projects.get,resourcemanager.projects.getIamPolicy,secretmanager.secrets.get,secretmanager.secrets.getIamPolicy,secretmanager.versions.get,serviceusage.services.use,storage.buckets.get,storage.buckets.getIamPolicy'
gcloud iam roles list --project="$project" --show-deleted --format=json > "$tmp/roles.json"
jq -e 'type == "array" and all(.[]; (.name | type) == "string")' "$tmp/roles.json"
if jq -e --arg r "projects/$project/roles/stoopMetricsProofReader" 'any(.[]; .name == $r)' "$tmp/roles.json" >/dev/null; then
  jq -e --arg r "projects/$project/roles/stoopMetricsProofReader" 'all(.[] | select(.name == $r); .deleted != true and .stage != "DELETED")' "$tmp/roles.json"
  gcloud iam roles update stoopMetricsProofReader --project="$project" --title='Stoop metrics proof reader' --permissions="$proof_permissions" --stage=GA --quiet
else
  gcloud iam roles create stoopMetricsProofReader --project="$project" --title='Stoop metrics proof reader' --permissions="$proof_permissions" --stage=GA --quiet
fi
gcloud secrets list --project="$project" --format=json > "$tmp/secrets.json"
jq -e 'type == "array" and all(.[]; (.name | type) == "string")' "$tmp/secrets.json"
if ! jq -e --arg n "projects/$number/secrets/stoop-metrics-pkey" 'any(.[]; .name == $n)' "$tmp/secrets.json" >/dev/null; then
  gcloud secrets create stoop-metrics-pkey --project="$project" --replication-policy=automatic --quiet
fi
gcloud secrets describe stoop-metrics-pkey --project="$project" --format=json > "$tmp/secret.json"
jq -e '.replication.automatic != null' "$tmp/secret.json"
gcloud secrets versions list stoop-metrics-pkey --project="$project" --format=json > "$tmp/versions.json"
jq -e --arg n "projects/$number/secrets/stoop-metrics-pkey/versions/1" 'type == "array" and all(.[]; .name == $n)' "$tmp/versions.json"
```

The secret container starts without a payload. The approved bootstrap job creates version 1. The version listing may be empty before that first apply.

### 5. Check existing trust before granting access

```bash
gcloud iam workload-identity-pools list --project="$project" --location=global --show-deleted --format=json > "$tmp/pools.json"
jq -e 'type == "array" and all(.[]; (.name | type) == "string" and (.state | type) == "string") and ([.[].name] | length == (unique | length))' "$tmp/pools.json"
jq -e --arg n "$pool_resource" 'all(.[] | select(.name == $n); .state == "ACTIVE" and (.disabled // false) == false)' "$tmp/pools.json"
if jq -e --arg n "$pool_resource" 'any(.[]; .name == $n)' "$tmp/pools.json" >/dev/null; then
  gcloud iam workload-identity-pools providers list --project="$project" --location=global --workload-identity-pool="$pool" --show-deleted --format=json > "$tmp/providers.json"
  jq -e --arg n "$provider_resource" 'type == "array" and length <= 1 and all(.[]; .name == $n and .state == "ACTIVE" and (.disabled // false) == false)' "$tmp/providers.json"
fi
gcloud projects get-ancestors-iam-policy "$project" --format=json > "$tmp/ancestors.json"
python3 collector/terraform/check-trust.py ancestors --project-id "$project" --project-number "$number" "$tmp/ancestors.json"
gcloud projects get-iam-policy "$project" --format=json > "$tmp/project-policy.json"
gcloud secrets get-iam-policy stoop-metrics-pkey --project="$project" --format=json > "$tmp/secret-policy.json"
gcloud storage buckets get-iam-policy "gs://$bucket" --format=json > "$tmp/bucket-policy.json"
gcloud iam service-accounts list --project="$project" --format=json > "$tmp/accounts.json"
args=(preflight-iam --project-id "$project" --project-number "$number" --project-policy "$tmp/project-policy.json" --secret-policy "$tmp/secret-policy.json" --service-accounts-list "$tmp/accounts.json" --bucket "$bucket" --bucket-policy "$tmp/bucket-policy.json")
for ident in apply plan run; do
  email=stoop-metrics-$ident@$project.iam.gserviceaccount.com
  gcloud iam service-accounts get-iam-policy "$email" --project="$project" --format=json > "$tmp/$ident-policy.json"
  args+=(--service-account "$ident=$tmp/$ident-policy.json")
done
i=0
while IFS= read -r email; do
  [[ "$email" =~ ^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+$ ]]
  gcloud iam service-accounts keys list --iam-account="$email" --project="$project" --managed-by=user --format=json > "$tmp/keys-$i.json"
  args+=(--keys "$email=$tmp/keys-$i.json")
  i=$((i+1))
done < <(jq -r '.[].email' "$tmp/accounts.json")
python3 collector/terraform/check-trust.py "${args[@]}"
```

### 6. Grant the reviewed IAM roles

```bash
for role in roles/artifactregistry.admin roles/datastore.owner roles/firebasehosting.admin roles/firebaserules.admin roles/logging.configWriter roles/serviceusage.serviceUsageConsumer roles/run.admin roles/cloudscheduler.admin roles/datastore.indexAdmin roles/artifactregistry.writer; do
  gcloud projects add-iam-policy-binding "$project" --member="serviceAccount:$apply" --role="$role" --condition=None --quiet
done
for role in roles/run.viewer roles/logging.viewer roles/firebaserules.viewer roles/iam.workloadIdentityPoolViewer roles/firebasehosting.viewer "projects/$project/roles/stoopMetricsProofReader"; do
  gcloud projects add-iam-policy-binding "$project" --member="serviceAccount:$plan" --role="$role" --condition=None --quiet
done
gcloud projects add-iam-policy-binding "$project" --member="serviceAccount:$runtime" --role=roles/datastore.user "--condition=expression=resource.name=='projects/$project/databases/(default)',title=stoop-metrics-collector-database" --quiet
gcloud iam service-accounts add-iam-policy-binding "$runtime" --project="$project" --member="serviceAccount:$apply" --role=roles/iam.serviceAccountUser --condition=None --quiet
gcloud secrets add-iam-policy-binding stoop-metrics-pkey --project="$project" --member="serviceAccount:$apply" --role=roles/secretmanager.secretVersionAdder --condition=None --quiet
gcloud secrets add-iam-policy-binding stoop-metrics-pkey --project="$project" --member="serviceAccount:$apply" --role=roles/secretmanager.viewer --condition=None --quiet
gcloud secrets add-iam-policy-binding stoop-metrics-pkey --project="$project" --member="serviceAccount:$runtime" --role=roles/secretmanager.secretAccessor --condition=None --quiet
gcloud storage buckets add-iam-policy-binding "gs://$bucket" --member="serviceAccount:$apply" --role=roles/storage.legacyBucketReader --condition=None --quiet
for root in bootstrap runtime; do
  gcloud storage buckets add-iam-policy-binding "gs://$bucket" --member="serviceAccount:$apply" --role=roles/storage.objectUser "--condition=expression=resource.name.startsWith('projects/_/buckets/$bucket/objects/collector/$root/'),title=stoop-metrics-$root-state" --quiet
  gcloud storage buckets add-iam-policy-binding "gs://$bucket" --member="serviceAccount:$plan" --role=roles/storage.objectViewer "--condition=expression=resource.name=='projects/_/buckets/$bucket/objects/collector/$root/default.tfstate',title=stoop-metrics-$root-plan-state" --quiet
done
```

### 7. Create or update the single WIF provider, then bind identities

```bash
if ! jq -e --arg n "$pool_resource" 'any(.[]; .name == $n)' "$tmp/pools.json" >/dev/null; then
  gcloud iam workload-identity-pools create "$pool" --project="$project" --location=global --display-name='Stoop GitHub' --quiet
fi
gcloud iam workload-identity-pools providers list --project="$project" --location=global --workload-identity-pool="$pool" --show-deleted --format=json > "$tmp/providers.json"
jq -e --arg n "$provider_resource" 'type == "array" and length <= 1 and all(.[]; .name == $n and .state == "ACTIVE" and (.disabled // false) == false)' "$tmp/providers.json"
mapping="^~^google.subject=assertion.sub~attribute.stoop_identity=assertion.sub == 'repo:jwaldrip@43164/stoop@1461965814:environment:production-bootstrap' && assertion.job_workflow_ref == 'jwaldrip/stoop/.github/workflows/collector-deploy.yml@refs/heads/main' ? 'apply' : assertion.sub == 'repo:jwaldrip@43164/stoop@1461965814:environment:production' && assertion.job_workflow_ref == 'jwaldrip/stoop/.github/workflows/collector-deploy.yml@refs/heads/main' ? 'apply' : assertion.sub == 'repo:jwaldrip@43164/stoop@1461965814:ref:refs/heads/main' && assertion.job_workflow_ref == 'jwaldrip/stoop/.github/workflows/collector-deploy.yml@refs/heads/main' ? 'plan' : 'none'"
condition="assertion.repository_id == '1461965814' && assertion.repository_owner_id == '43164' && assertion.event_name == 'push' && assertion.ref == 'refs/heads/main' && assertion.workflow_ref == 'jwaldrip/stoop/.github/workflows/collector.yml@refs/heads/main' && attribute.stoop_identity != 'none'"
if jq -e 'length == 0' "$tmp/providers.json" >/dev/null; then
  gcloud iam workload-identity-pools providers create-oidc "$provider" --project="$project" --location=global --workload-identity-pool="$pool" --issuer-uri=https://token.actions.githubusercontent.com "--attribute-mapping=$mapping" "--attribute-condition=$condition" --quiet
else
  gcloud iam workload-identity-pools providers update-oidc "$provider" --project="$project" --location=global --workload-identity-pool="$pool" --issuer-uri=https://token.actions.githubusercontent.com --allowed-audiences= "--attribute-mapping=$mapping" "--attribute-condition=$condition" --quiet
fi
gcloud iam workload-identity-pools describe "$pool" --project="$project" --location=global --format=json > "$tmp/pool.json"
gcloud iam workload-identity-pools providers list --project="$project" --location=global --workload-identity-pool="$pool" --show-deleted --format=json > "$tmp/providers.json"
gcloud iam workload-identity-pools providers describe "$provider" --project="$project" --location=global --workload-identity-pool="$pool" --format=json > "$tmp/provider.json"
python3 collector/terraform/check-trust.py provider --project-number "$number" --pool "$tmp/pool.json" --providers "$tmp/providers.json" --provider "$tmp/provider.json"
for ident in apply plan; do
  email=stoop-metrics-$ident@$project.iam.gserviceaccount.com
  member=principalSet://iam.googleapis.com/$pool_resource/attribute.stoop_identity/$ident
  gcloud iam service-accounts add-iam-policy-binding "$email" --project="$project" --member="$member" --role=roles/iam.workloadIdentityUser --condition=None --quiet
done
```

### 8. Set variables and verify every binding

```bash
gh variable set METRICS_GCP_PROJECT --repo "$repo" --body "$project"
gh variable set METRICS_GCP_PROJECT_NUMBER --repo "$repo" --body "$number"
gh variable set METRICS_WIF_PROVIDER --repo "$repo" --body "$provider_resource"
gh variable set METRICS_TF_STATE_BUCKET --repo "$repo" --body "$bucket"
gh api "$api/actions/variables?per_page=100" > "$tmp/variables.json"
jq -e --arg p "$project" --arg n "$number" --arg w "$provider_resource" --arg b "$bucket" '.total_count == (.variables | length) and ([.variables[] | select(.name == "METRICS_GCP_PROJECT" and .value == $p)] | length) == 1 and ([.variables[] | select(.name == "METRICS_GCP_PROJECT_NUMBER" and .value == $n)] | length) == 1 and ([.variables[] | select(.name == "METRICS_WIF_PROVIDER" and .value == $w)] | length) == 1 and ([.variables[] | select(.name == "METRICS_TF_STATE_BUCKET" and .value == $b)] | length) == 1 and all(.variables[]; .name != "METRICS_DEPLOYER")' "$tmp/variables.json"
gcloud iam roles describe stoopMetricsProofReader --project="$project" --format=json > "$tmp/role.json"
python3 collector/terraform/check-trust.py proof-role --project-id "$project" "$tmp/role.json"
collector/terraform/owner-setup.sh verify "$project" "$number" "$bucket"
```

If the obsolete `METRICS_DEPLOYER` variable exists, inspect its consumers and obtain authorization before deleting it with `gh variable delete METRICS_DEPLOYER --repo "$repo"`. Then repeat variable readback and verification. The final verification reads account, project, bucket, secret and ancestor IAM, provider configuration, enabled APIs, environments, variables and key inventories. It does not verify other resource-level or indirect grants.

### 9. Activate, verify the deployment and read back DNS

After independent security review and owner setup, use a separately approved PR to remove the dormant `false` guard in `.github/workflows/collector.yml`. The push to `main` runs the plans and protected applies. Review both environment prompts and each plan summary before approval. Do not start the reusable deploy workflow from a workstation. All three runtime switches remain off by default; a separate reviewed deployment must enable reads, and report classes are enabled separately.

```bash
gh run list --repo "$repo" --workflow collector.yml --branch main --limit 10
gh pr view 180 --repo "$repo" --json state,headRefOid,mergeCommit
main_sha=$(gh api "$api/commits/main" --jq .sha)
export main_sha
run_id=$(gh run list --repo "$repo" --workflow collector.yml --branch main --limit 100 --json databaseId,headSha,event --jq '.[] | select(.headSha == env.main_sha and .event == "push") | .databaseId' | head -n 1)
[[ "$run_id" =~ ^[0-9]+$ ]]
gh run view "$run_id" --repo "$repo" --json headSha,status,conclusion,jobs,url
gh api "$api/actions/runs/$run_id/pending_deployments"
```

When the bootstrap job is required, review its plan summary and approve `production-bootstrap` through GitHub. On a first deployment, wait for that job to create the Hosting custom domain; on later deployments the bootstrap job may be skipped. Do not approve `production` yet. The proof job contacts the public domain after deployment, so DNS and the certificate must be ready before that approval.

Read the domain's requested records and compare them with authoritative DNS:

```bash
gh run view "$run_id" --repo "$repo" --json headSha,status,conclusion,jobs,url
gh api "$api/actions/runs/$run_id/pending_deployments"
token=$(gcloud auth print-access-token)
curl --silent --show-error --fail-with-body --config <(printf 'header = "Authorization: Bearer %s"\n' "$token") "https://firebasehosting.googleapis.com/v1beta1/projects/$project/sites/$project-metrics/customDomains/metrics.stoop.build" > "$tmp/domain.json"
unset token
jq '{hostState,ownershipState,cert,requiredDnsUpdates,issues,reconciling}' "$tmp/domain.json"
dig +short NS stoop.build
dig +trace metrics.stoop.build A
dig +short CNAME metrics.stoop.build
dig +short A metrics.stoop.build
dig +short AAAA metrics.stoop.build
dig +short TXT metrics.stoop.build
if jq -e '.hostState == "HOST_ACTIVE" and .ownershipState == "OWNERSHIP_ACTIVE" and .cert.state == "CERT_ACTIVE" and ((.issues // []) | length == 0)' "$tmp/domain.json" >/dev/null; then echo 'DNS and certificate ready'; else echo 'STOP: DNS or certificate is not ready; do not approve production.' >&2; fi
```

Use the DNS owner's approved change path for exactly the records in `requiredDnsUpdates`; do not invent record values. Repeat the domain and DNS readback until it prints `DNS and certificate ready`. Only then review the runtime plan summary and approve `production`.

```bash
gh run watch "$run_id" --repo "$repo" --exit-status
gh run view "$run_id" --repo "$repo" --json headSha,conclusion,jobs,url | jq -e --arg sha "$main_sha" '.headSha == $sha and .conclusion == "success"'
gcloud run services describe stoop-metrics --project="$project" --region=us-central1 --format=json
gcloud firestore fields ttls list --project="$project" --database='(default)' --format=json
gcloud artifacts docker tags list "us-central1-docker.pkg.dev/$project/collector/stoop-metrics" --project="$project" --format=json
curl --silent --show-error --include -H 'Origin: https://stoop.build' https://metrics.stoop.build/v1/totals
```

Match the run to the reviewed main commit and inspect its checks, environment approvals and deploy proof. Before reads are enabled, an uncached totals request should return 410 with `Access-Control-Allow-Origin: *`. A 410 does not prove data collection. Badge IDs come only from an authenticated claim; never invent one for a probe.

If the first public proof already failed, treat the deployed revision as unverified. Revert to a known-good revision through the reviewed CI path before investigating. On the first deployment there may be no previous collector revision: reverting the workflow's activation guard alone does not withdraw the deployed service. Keep all switches off and arrange a reviewed CI change that contains public serving before retrying; the current rail has no automatic first-deployment withdrawal. Read the failed run and serving revision without modifying them:

```bash
gh run view "$run_id" --repo "$repo" --json headSha,conclusion,jobs,url
gcloud run services describe stoop-metrics --project="$project" --region=us-central1 --format=json > "$tmp/serving.json"
jq '{metadata: {name: .metadata.name, labels: .metadata.labels}, status: .status}' "$tmp/serving.json"
```

After containment and DNS readiness, restore through a reviewed main-branch change and observe its new run. If the same commit still serves and the owner has contained the failure without changing it, use the Actions UI to re-run the failed dispatcher jobs, then read the same run with `gh run watch "$run_id" --repo "$repo" --exit-status`. A new serving commit needs its own main-branch run and proof; rerunning proof for an older commit does not verify it.

### 10. Start or stop CI reporting

After the separate CI reporting change has landed, enable collector reads and reports through reviewed deployments and verify their live behavior. Then set the opt-in repository variable. The reporting change limits reports to default-branch push jobs.

```bash
gh variable set METRICS_CI_REPORT --repo jwaldrip/stoop --body on
gh variable get METRICS_CI_REPORT --repo jwaldrip/stoop
```

To stop CI reporting, remove the opt-in and read back the complete repository variable list:

```bash
gh variable delete METRICS_CI_REPORT --repo jwaldrip/stoop
gh api 'repos/jwaldrip/stoop/actions/variables?per_page=100' > "$tmp/variables.json"
jq -e '.total_count == (.variables | length) and all(.variables[]; .name != "METRICS_CI_REPORT")' "$tmp/variables.json"
```

## Spending and containment

The owner is responsible for configuring and handling the $25 alert. It is an alert, not a hard spending cap. Cloud Run is public at its `run.app` address because Firebase Hosting rewrites require ingress `ALL`. The per-instance request limits and maximum instance count limit load; they do not make requests free. Scheduled requests also continue unless the owner changes the schedule through the approved deployment path.

The runtime Terraform switches are `reports_accepted`, `developer_reports_accepted`, and `reads_accepted`. All three default to `false`. Change switches through a reviewed deployment and verify the resulting revision and outputs. Disable the relevant report switch to return 410 for that report class. Disable reads to return an empty, `no-store` 410 for cache misses before a Firestore read. A fresh in-process cache hit can still be served while reads are disabled. A new Cloud Run revision starts with an empty process cache.

Firebase Hosting's CDN can continue serving prior cached responses after the read switch changes: badge responses advertise up to 3,600 seconds and JSON totals up to 600 seconds. A disabled uncached read returns `no-store`. Scheduler requests to `/v1/totals` can receive 410 while reads are disabled. If reads remain disabled beyond the 35-day job retention period, the aggregate can retain unverified days in `since_launch` when the expired jobs can no longer be reconciled.

The request-log exclusion applies only to the project's `_Default` sink. It does not apply to other project sinks, folder or organization sinks, or other logging charges. Check those sinks separately.

## Registry retention and rollback

Images are pushed by digest. The registry cleanup policy retains the ten most recent versions and deletes untagged versions older than seven days, subject to the registry's cleanup schedule. The mutable `serving`, `rollback`, and `candidate` tags protect the current, prior and in-flight digests. Before pushing, the workflow points `serving` and `rollback` to the live digest. It tags the new digest `candidate` before deployment and moves `serving` after confirming the new digest is live. Other tagged artifacts remain retained because the delete policy covers untagged images only. An interrupted run can leave an untagged unused build for cleanup. Check the deployed digest and protection tags during the first authorized rollout.

## PKEY rotation and deletion

**Do not revoke, disable, replace or destroy version 1 as a routine rotation.** Project keys are derived using the current PKEY, and `/v1/delete` currently derives only the current key. Switching keys without compatibility support would leave earlier rows outside a caller's deletion path.

Before rotation, merge and deploy a reviewed change that accepts a legacy key and makes deletion cover project keys derived from both the current and legacy secrets. It must preserve deletion for all previously written rows, including across retries. Then create a new secret version as a new resource, keep version 1 available as the legacy key, and mount the new version as current. Verify both old-key and new-key deletions in a safe test environment before changing production traffic. The owner must verify that no rows written under the old key remain before unmounting and disabling version 1. CI has no secret-version destruction permission.

The alternative is an explicit owner-approved purge of the affected `jobs` and `projects` records before revocation. A purge is destructive and must be separately authorized. Merely waiting for TTL, changing the current key, or receiving a successful delete for the new key is not proof that the old-key rows are gone.

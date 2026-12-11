# Collector operations

The main-branch deployment rail runs for pushes that change collector inputs after its tests pass. Owner setup alone does not deploy it.

## Shared passes setup

**Hosted policy.** The stoop-hosted deployment serves metrics only. Shared passes are a component for customers to deploy in their own project. The hosted pipeline may keep a `stoop-passes` service that is disabled, never an enabled one: `check-plan.py` refuses any plan with `passes_enabled` true, allows no storage bucket or bucket IAM resource in either root, and the deploy job's "Verify passes service stays disabled" step requires the service revision to match the commit and image and its `POST /v1/pathsets` to answer 410 with `Cache-Control: no-store` from the container. `/healthz` is not a usable probe on `run.app`: Google Frontend reserves it and answers with its own 404 page, so the container never sees it. Setting `STOOP_PASSES_PROVISIONED` to false would plan a delete of the existing `stoop-passes` service, which `check-plan.py` refuses (only Firestore indexes may be deleted); retiring the service needs its own reviewed change. The service account and bucket made by `passes-apply` are outside Terraform and are untouched by any plan.

The passes runtime starts only after the owner provisions its private bucket and identity. Run these from the repository root in the authenticated owner session:

```bash
collector/terraform/owner-setup.sh passes-print stoop-metrics 423865385875 stoop-metrics-tfstate
collector/terraform/owner-setup.sh passes-apply stoop-metrics 423865385875 stoop-metrics-tfstate
collector/terraform/owner-setup.sh passes-verify stoop-metrics 423865385875 stoop-metrics-tfstate
```

`passes-print` is read-only. `passes-apply` creates the `stoop-metrics-passes-run` service account and `stoop-metrics-passes` bucket only when absent. The bucket uses Standard storage in `us-central1`, uniform access, public-access prevention, disabled soft delete, a one-day staging lifecycle, and an eight-day verified-object custom-time lifecycle. It grants that account `roles/storage.objectUser` on the bucket and database-scoped `roles/datastore.user`. It grants `roles/iam.serviceAccountUser` to `stoop-metrics-deploy-apply` on the passes account and `roles/iam.serviceAccountTokenCreator` to the passes account on itself. It verifies these boundaries before setting the `STOOP_PASSES_PROVISIONED` repository variable. `passes-verify` checks them again. It does not read or replace the collector owner secret.

CI adds Firestore TTL policies independently of owner setup. After setup, a qualifying main-branch collector deployment creates the `stoop-passes` Cloud Run service with sharing off by default and verifies its revision and health. An unauthenticated `POST /v1/pathsets` returns 410 while sharing is off. Enable sharing in a separate change after verification; the same request then returns 401. Provisioning alone does not deploy the service.

The service trusts the job. It cannot tell stoop from other code running as the job's user. Its boundaries are the verified GitHub repository claim, cross-repository isolation, the allowlist of two repositories, one of them private, size and rate limits, create-only object URLs, BLAKE3 verification before promotion, and expiry. A repository's own jobs can publish or contest its passes.

Each object is capped at 64 MiB. Add repositories and optional per-repository `quota_bytes` overrides together in `passes_repositories` in `collector/terraform/runtime/variables.tf`; an omitted override defaults to 1 GiB. The allowance covers the current and preceding nine UTC calendar dates, with a 64 KiB minimum charge per attempt. Each attempt uses a unique create-only staging key and remains charged for the whole window. Staging objects have a one-day lifecycle; verified objects have an eight-day custom-time lifecycle. Finalization may occur up to one day after reservation, so verified data can outlast the shortest effective window. If both lifecycle rules run exactly one day late, up to three times a repository's allowance can coexist as object data. GCS does not bound deletion delay, so stored bytes can exceed that figure by objects whose lifecycle deletion is later.

For the first deployment, a reused blob remains eligible for lifecycle deletion eight days after its original promotion; a newer pass does not extend its lifetime. If it expires first, a missing path-list blob makes shared lookup for the key fail wide, so the command runs instead of skipping. The next successful publication using that path list uploads it again when the service reports it missing, subject to rate and quota limits. A different path list does not repair the missing one.

An empty bucket, empty Firestore collections, and a Cloud Run service with zero instances incur no storage or idle-instance charge. Uploads, Firestore operations, request handling, and retained bytes are billed under [Cloud Storage](https://cloud.google.com/storage/pricing), [Firestore](https://cloud.google.com/firestore/pricing), and [Cloud Run](https://cloud.google.com/run/pricing) pricing. The fake GCS emulator does not validate signed URL signatures or XML precondition headers. The tests adapt the header to an emulator precondition; production GCS and IAM enforcement remain unproven until owner setup, `passes-verify`, and a live probe.

## Trust and deployment gates

The provider accepts only push runs on `main` from repository ID `1461965814`, owner ID `43164`, through `.github/workflows/collector.yml` and `.github/workflows/collector-deploy.yml`. It maps the immutable subject to:

| Identity | Use | GitHub environment |
| --- | --- | --- |
| `stoop-metrics-plan` | Trust checks, plan previews and proof | None |
| `stoop-metrics-bootstrap-apply` | Bootstrap apply | `production-bootstrap` |
| `stoop-metrics-deploy-apply` | Runtime apply | `production` |
| `stoop-metrics-run` | Cloud Run runtime | Not federated |

The run account's direct `serviceAccountUser` binding is limited to deploy-apply. The trusted human owner and permitted Google-managed agents may also have project or inherited authority. Deploy-apply can deploy code that reads the runtime secret and data. Bootstrap-apply has separate Firestore owner, log configuration and secret-version creation authority. The retired identities `stoop-metrics-apply`, `stoop-metrics-bootstrap`, `stoop-metrics-deploy` and `stoop-metrics-proof`, and the old WIF attributes, receive no grants.

No environment pauses a deployment for a person. `production-bootstrap` and `production` prohibit administrator bypass, allow only `main`, and carry no required reviewer and no wait timer. The controls are code: the main-only branch policy, the `check-trust.py environment` readback (preflight, bootstrap and deploy each refuse an environment with a reviewer, a timer, an extra rule, another branch or administrator bypass), the cloud trust check, the read-only plan whose action counts each apply must match, and the readiness gate below. The repository owner can change the workflow, its variables and the pinned owner secret. IAM checks depend on the human owner, that GitHub owner, Google, Workspace super administrators, and the explicitly exempt Google-managed service agents. The checks do not establish the trustworthiness of any of them.

The `plan_runtime` job runs `collector/scripts/check-domain-ready.sh` before the plan. It reads the Firebase Hosting custom domain `metrics.stoop.build` with the plan identity's token and fails unless `hostState` is `HOST_ACTIVE`, `ownershipState` is `OWNERSHIP_ACTIVE`, the certificate is `CERT_ACTIVE` and `issues` is empty. An unreadable response, a failed read or a missing domain also fails. `deploy` needs `plan_runtime`, so nothing deploys until the gate passes. It replaces the human check that used to precede the production approval.

### Removing the reviewers (one-time order)

The checkers require the final state, so the owner removes the reviewer rule from `production-bootstrap`, `production` and `stoop-dns-production` once, before merging the change that removes the approvals. Every step that can run before the merge fails closed and changes nothing in the cloud:

```bash
repo=jwaldrip/stoop
env_json='{"wait_timer":0,"prevent_self_review":false,"reviewers":[],"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true},"can_admins_bypass":false}'
for environment in production-bootstrap production stoop-dns-production; do
  printf '%s' "$env_json" | gh api --method PUT "repos/$repo/environments/$environment" --input -
  gh api "repos/$repo/environments/$environment" > "$tmp/env-$environment.json"
  gh api "repos/$repo/environments/$environment/deployment-branch-policies" > "$tmp/branches-$environment.json"
done
for environment in production-bootstrap production; do
  python3 collector/terraform/check-trust.py environment "$tmp/env-$environment.json" "$tmp/branches-$environment.json"
done
python3 deploy/terraform/check-environment.py "$tmp/env-stoop-dns-production.json" "$tmp/branches-stoop-dns-production.json"
```

1. Run the block above. The PUT keeps each environment's `main` branch policy and administrator-bypass setting; the readback checks must exit 0 for all three.
2. Merge the pull request. Its push to `main` runs the new checkers and deploys without a pause once the readiness gate passes.

If the pull request is merged first, the push run fails closed at the environment check (collector preflight, DNS preflight) because reviewers remain. Remove them as above and re-run the failed jobs in the Actions UI. Between step 1 and the merge, a `main` push that still runs the old checker also fails closed at its environment check, before any cloud authentication.

For impersonation-capable project roles, Google service-agent exemptions are limited to these exact principal and predefined-role pairs, where `N` is the project number:

| Principal | Role |
| --- | --- |
| `service-N@serverless-robot-prod.iam.gserviceaccount.com` | `roles/run.serviceAgent` |
| `service-N@gcp-sa-cloudscheduler.iam.gserviceaccount.com` | `roles/cloudscheduler.serviceAgent` |
| `service-N@gcp-sa-firebase.iam.gserviceaccount.com` | `roles/firebase.managementServiceAgent` |

The Firebase management role includes project IAM policy modification, so trusting this Google-managed control-plane agent is material. A different dangerous role on one of these agents, including Owner or Token Creator, is rejected. Other dangerous service-agent pairs also fail closed. Non-dangerous grants still require readable role definitions.

The state-bucket boundary also trusts the project-level pairs `service-N@serverless-robot-prod.iam.gserviceaccount.com` with `roles/run.serviceAgent`, `service-N@gcp-sa-firebase.iam.gserviceaccount.com` with `roles/firebase.managementServiceAgent`, `service-N@gcp-sa-firestore.iam.gserviceaccount.com` with `roles/firestore.serviceAgent`, and `service-N@firebase-rules.iam.gserviceaccount.com` with `roles/firebaserules.system`, where `N` is the collector project number. Jason accepted the Firebase Rules agent's risk on 2026-12-05: its role can create, update and delete state objects, but cannot change bucket or object IAM or bucket configuration. Trusting these Google-managed principals permits the corresponding Google services to exercise their roles. The project-local Firebase Admin SDK service account may have only `roles/firebase.sdkAdminServiceAgent` and no user-managed keys. Other effective state writers or administrators fail the check.

Moving the project or one of its ancestor folders can change the IAM policies inherited by the state bucket. At every inspected scope, `resourcemanager.projects.move` and `resourcemanager.folders.move` are dangerous: only the pinned owner may hold either permission, without a condition. Collector identities, Google service agents, and the Admin SDK account have no exemption for them. According to the [Resource Manager role reference](https://cloud.google.com/iam/docs/roles-permissions/resourcemanager), project move authority appears in roles including Owner, Editor, Project Mover, Folder Mover, Folder Admin, Resource Manager Editor, and the Deployment Manager service agent. Folder move authority appears in Folder Mover and Folder Admin roles. Other holders fail preflight and appear in the private possible-state-authority report. This does not inventory authority held only at a destination or protect against later changes by trusted authorities.

Before grants, owner preflight inventories possible state authority as JSON rows. IAM rows identify the scope, principal, role and whether the binding is conditional, including expanded convenience principals. The report also includes pinned collector and Google-agent bindings when they are read-only, so extra grants can be identified. HMAC rows identify the service account. Managed-folder rows include `may_apply_to_state_prefix` for overlap with `collector/bootstrap` or `collector/runtime`. The conditional flag records presence only; preflight does not evaluate the condition.

Preflight prints the report only after reading and validating every managed-folder page, each folder IAM policy and each referenced role definition. If any evidence cannot be verified, it reports an incomplete inventory and fails closed. After reporting the writers, it refuses any managed folder, even one with an empty policy.

The report replaces the authorized human principal with `<pinned owner>` in direct and expanded entries, and does not print the owner hash or condition expressions. Inspect this inventory in the private owner session. CI emits no inventory. A state bucket in a project without Firebase is an alternative for an owner who does not accept these principals, but the current setup requires the bucket to belong to the collector project; using another project requires a separately reviewed change.

`METRICS_OWNER_PRINCIPAL_SHA256` pins the authorized human user for both setup and CI. It is lowercase SHA-256 of UTF-8 `user:` followed by the case-folded active account email. The digest is a stable comparison token stored as a GitHub Actions repository secret. Setup derives it locally without printing the email or digest. GitHub does not return existing secret values, so secret metadata alone cannot prove a match. At the inspected scopes, CI rejects a different user or a group or external principal holding impersonation-capable authority, unreadable roles and unsafe grants.

The same-repository `workflow_call` explicitly passes this secret from the caller to the reusable workflow. GitHub documents [declared and passed secrets in reusable workflows](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows#using-inputs-and-secrets-in-a-reusable-workflow) and [the caller's GitHub context](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations#github-context). GitHub masks registered secret values in workflow logs, and the step disables shell tracing and prints neither the digest nor its input. The step rejects a missing or malformed digest. The secret wiring and log masking remain unverified in a real GitHub run.

The checks read project and ancestor IAM, both effective key restrictions and the unfiltered, paginated source organization policies at every scope, every listed service-account policy and user-managed key inventory, and current role definitions on project, ancestor and service-account bindings. Planned project and account roles are also read and checked before grant, even when no binding exists yet. Effective policies alone can omit conditions, so conditional source policies are rejected. They inspect the reviewed secret, state bucket, custom role and complete provider configuration. These are point-in-time observations, not protection against subsequent changes by the trusted owner, Google or other authorities. The checks do not enumerate all resource-level data-plane grants or indirect authority outside the inspected policies. An unreadable role or policy fails closed.

Plan can read logs, IAM metadata and the two state objects. Its preview copies state to a local backend rather than locking remote state. State or resources can change before apply. Each apply regenerates a locked plan and compares action counts to the preview; matching counts do not prove every value is identical.

## Owner setup runbook

Do not execute this runbook during preparation. It is for the separately authorized owner rollout from the reviewed revision. Use a private Bash session with `gcloud`, `gh`, `jq`, `curl` and `python3`. Disable shell tracing and keep the temporary files private. Stop on a failed command, conflicting variable or environment, inaccessible policy, drifted role or provider, or unexpected grant. Do not interpret a read failure as absence.

The single mutating entry point is `owner-setup.sh apply`. The phase blocks below spell out its writes for review, including their conditions; they are not an alternative batch to run around its checks.

```bash
set +x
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
bootstrap_apply=stoop-metrics-bootstrap-apply@$project.iam.gserviceaccount.com
deploy_apply=stoop-metrics-deploy-apply@$project.iam.gserviceaccount.com
plan=stoop-metrics-plan@$project.iam.gserviceaccount.com
runtime=stoop-metrics-run@$project.iam.gserviceaccount.com
tmp=$(mktemp -d "${TMPDIR:-/tmp}/stoop-metrics-review.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
collector/terraform/owner-setup.sh print "$project" "$number" "$bucket"
```

Review the output and this runbook. Only the owner, after authorizing setup, runs:

```bash
collector/terraform/owner-setup.sh apply "$project" "$number" "$bucket"
```

### 1. Read-only identity, variable and environment preflight

Setup rejects `CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT` and `CLOUDSDK_AUTH_ACCESS_TOKEN_FILE` when set, reads `gcloud config get auth/impersonate_service_account`, and requires exactly one active non-service-account user from `gcloud auth list --filter=status:ACTIVE --format='value(account)'`. It derives the digest locally without logging its input. Before any write, it refuses `METRICS_DEPLOYER`, the legacy owner variable, an existing owner secret, or conflicting values in the four configuration variables. It reads secret metadata, not the secret value. The project number, immutable GitHub subject and pre-existing bucket's uniform access, public access prevention and versioning must match.

Setup inventories both environments and branch policies before changing either. Existing rules must have no wait timer and at most the `main` branch rule; a former sole reviewer 43164 is tolerated here because setup's write removes it.

### 2. APIs, first cloud trust preflight, then Firebase

Setup performs these writes only after phase 1:

```bash
gcloud services enable artifactregistry.googleapis.com cloudresourcemanager.googleapis.com cloudscheduler.googleapis.com firebase.googleapis.com firebasehosting.googleapis.com firebaserules.googleapis.com firestore.googleapis.com iam.googleapis.com iamcredentials.googleapis.com logging.googleapis.com orgpolicy.googleapis.com run.googleapis.com secretmanager.googleapis.com serviceusage.googleapis.com sts.googleapis.com --project="$project" --quiet
```

Next it invokes `collector/scripts/verify-cloud-trust.sh preflight "$project" "$number" "$bucket" "$owner_sha256"`. The digest is derived inside setup and is not echoed. The collector enumerates project and ancestor policies, every project service account and its policy and keys, role definitions, and existing role, secret, pool and provider inventories. An existing provider's issuer, audience, keys, mapping and condition are checked before any grant. An existing WIF principal without that checked provider is rejected. This preflight must pass before Firebase initialization, environment changes or collector-resource creation.

Only after that check does setup read the Firebase project. Only HTTP 404 permits a POST to `https://firebase.googleapis.com/v1beta1/projects/$project:addFirebase`, followed by polling the returned operation. HTTP 200 must identify this project; all other results stop setup. The second full preflight runs after initialization and before collector IAM grants.

For review, this is the conditional Firebase initialization write and operation readback used by the script; it is not run for HTTP 200 or any response other than 404:

```bash
token=$(gcloud auth print-access-token)
status=$(curl --silent --show-error --config <(printf 'header = "Authorization: Bearer %s"\nheader = "x-goog-user-project: %s"\nheader = "Content-Type: application/json"\n' "$token" "$project") --request POST --data '{}' --output "$tmp/firebase-operation.json" --write-out '%{http_code}' "https://firebase.googleapis.com/v1beta1/projects/$project:addFirebase")
[[ "$status" == 200 ]]
operation=$(jq -er '.name | select(type == "string" and test("^operations/[A-Za-z0-9_-]+$"))' "$tmp/firebase-operation.json")
done=false
for attempt in {1..60}; do
  status=$(curl --silent --show-error --config <(printf 'header = "Authorization: Bearer %s"\nheader = "x-goog-user-project: %s"\n' "$token" "$project") --output "$tmp/firebase-poll.json" --write-out '%{http_code}' "https://firebase.googleapis.com/v1beta1/$operation")
  [[ "$status" == 200 ]]
  jq -e '.error == null' "$tmp/firebase-poll.json" >/dev/null
  if jq -e '.done == true and (.response | type) == "object"' "$tmp/firebase-poll.json" >/dev/null; then done=true; break; fi
  sleep 5
done
unset token
[[ "$done" == true ]]
```

#### Required key-creation and key-upload restrictions

Both `iam.disableServiceAccountKeyCreation` and `iam.disableServiceAccountKeyUpload` must be effectively enforced without conditions. Existing user-managed keys also fail the inventory check: organization policies do not remove keys already issued. After APIs are enabled and before rerunning the first trust preflight, the owner reads both effective policies:

```bash
gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project="$project" --effective --format=json > "$tmp/key-creation-policy.json"
gcloud org-policies describe constraints/iam.disableServiceAccountKeyUpload --project="$project" --effective --format=json > "$tmp/key-upload-policy.json"
```

If either policy is missing, conditional or unenforced, stop. An organization policy administrator must inspect any existing project and inherited policies and approve the scope before changing them. Setting a policy replaces its project-level specification; do not overwrite an existing conditional policy or another owner's exceptions. For a separately authorized new project-level policy with no conflicting existing specification, the owner can use:

```bash
for constraint in iam.disableServiceAccountKeyCreation iam.disableServiceAccountKeyUpload; do
  printf '{"name":"projects/%s/policies/%s","spec":{"rules":[{"enforce":true}]}}\n' "$project" "$constraint" > "$tmp/$constraint.json"
  gcloud org-policies set-policy "$tmp/$constraint.json"
done
gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project="$project" --effective --format=json > "$tmp/key-creation-policy.json"
gcloud org-policies describe constraints/iam.disableServiceAccountKeyUpload --project="$project" --effective --format=json > "$tmp/key-upload-policy.json"
```

The operator needs permission to read and set organization policies at the chosen scope, such as `roles/orgpolicy.policyAdmin`; CI's plan role needs `orgpolicy.policies.get` and `orgpolicy.policies.list` on the project and list permission on each ancestor. Whether these policies can be set for this standalone project, or whether it has an organization parent, is not established. If the API refuses a standalone project or either effective policy or any source inventory cannot be proven, setup and activation remain blocked. Do not replace these checks with key inventory alone.

### 3. Protected environments

For each environment, setup uses the following payload and only adds a `main` policy when absent:

```bash
env_json='{"wait_timer":0,"prevent_self_review":false,"reviewers":[],"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true},"can_admins_bypass":false}'
for environment in production-bootstrap production; do
  printf '%s' "$env_json" | gh api --method PUT "$api/environments/$environment" --input -
  # Only when the inspected branch-policy list is empty:
  gh api --method POST "$api/environments/$environment/deployment-branch-policies" -f name=main -f type=branch
done
```

The script reads both protections back with `check-trust.py environment`. If GitHub does not retain `can_admins_bypass: false`, disable bypass in the environment settings and rerun; no IAM grant is allowed before readback passes.

### 4. Create absent resources, then recheck trust

Setup never overwrites an existing custom role or provider. These create commands run only for resources proven absent by the checked inventories:

```bash
for ident in bootstrap-apply deploy-apply plan run; do
  gcloud iam service-accounts create "stoop-metrics-$ident" --project="$project" --display-name="Stoop metrics $ident" --quiet
done
proof_permissions='artifactregistry.repositories.get,cloudscheduler.jobs.get,datastore.databases.getMetadata,datastore.indexes.get,datastore.indexes.list,datastore.schemas.get,datastore.schemas.list,firebase.projects.get,iam.roles.get,iam.serviceAccountKeys.list,iam.serviceAccounts.getIamPolicy,iam.serviceAccounts.list,orgpolicy.policies.get,orgpolicy.policies.list,resourcemanager.projects.get,resourcemanager.projects.getIamPolicy,secretmanager.secrets.get,secretmanager.secrets.getIamPolicy,secretmanager.versions.get,serviceusage.services.use,storage.buckets.get,storage.buckets.getIamPolicy,storage.hmacKeys.list,storage.managedFolders.getIamPolicy,storage.managedFolders.list'
gcloud iam roles create stoopMetricsProofReader --project="$project" --title='Stoop metrics proof reader' --permissions="$proof_permissions" --stage=GA --quiet
gcloud secrets create stoop-metrics-pkey --project="$project" --replication-policy=automatic --quiet
gcloud iam workload-identity-pools create "$pool" --project="$project" --location=global --display-name='Stoop GitHub' --quiet
mapping="^~^google.subject=assertion.sub~attribute.stoop_identity=assertion.sub == 'repo:jwaldrip@43164/stoop@1461965814:environment:production-bootstrap' && assertion.job_workflow_ref == 'jwaldrip/stoop/.github/workflows/collector-deploy.yml@refs/heads/main' ? 'bootstrap-apply' : assertion.sub == 'repo:jwaldrip@43164/stoop@1461965814:environment:production' && assertion.job_workflow_ref == 'jwaldrip/stoop/.github/workflows/collector-deploy.yml@refs/heads/main' ? 'deploy-apply' : assertion.sub == 'repo:jwaldrip@43164/stoop@1461965814:ref:refs/heads/main' && assertion.job_workflow_ref == 'jwaldrip/stoop/.github/workflows/collector-deploy.yml@refs/heads/main' ? 'plan' : 'none'"
condition="assertion.repository_id == '1461965814' && assertion.repository_owner_id == '43164' && assertion.event_name == 'push' && assertion.ref == 'refs/heads/main' && assertion.workflow_ref == 'jwaldrip/stoop/.github/workflows/collector.yml@refs/heads/main' && attribute.stoop_identity != 'none'"
gcloud iam workload-identity-pools providers create-oidc "$provider" --project="$project" --location=global --workload-identity-pool="$pool" --issuer-uri=https://token.actions.githubusercontent.com "--attribute-mapping=$mapping" "--attribute-condition=$condition" --quiet
```

Existing accounts must be enabled; the custom role must match exactly. The secret must have automatic replication and no version except version 1. The script then invokes the same cloud `preflight` a second time. It must pass with the complete provider present before any privilege grant.

### 5. Grant the reviewed roles

These commands are executed by setup after the second preflight:

```bash
for role in roles/artifactregistry.admin roles/datastore.owner roles/firebasehosting.admin roles/firebaserules.admin roles/logging.configWriter roles/serviceusage.serviceUsageConsumer; do
  gcloud projects add-iam-policy-binding "$project" --member="serviceAccount:$bootstrap_apply" --role="$role" --condition=None --quiet
done
for role in roles/run.admin roles/cloudscheduler.admin roles/datastore.indexAdmin roles/artifactregistry.writer roles/firebasehosting.admin roles/serviceusage.serviceUsageConsumer; do
  gcloud projects add-iam-policy-binding "$project" --member="serviceAccount:$deploy_apply" --role="$role" --condition=None --quiet
done
for role in roles/run.viewer roles/logging.viewer roles/firebaserules.viewer roles/iam.workloadIdentityPoolViewer roles/firebasehosting.viewer "projects/$project/roles/stoopMetricsProofReader"; do
  gcloud projects add-iam-policy-binding "$project" --member="serviceAccount:$plan" --role="$role" --condition=None --quiet
done
gcloud projects add-iam-policy-binding "$project" --member="serviceAccount:$runtime" --role=roles/datastore.user "--condition=expression=resource.name=='projects/$project/databases/(default)',title=stoop-metrics-collector-database" --quiet
gcloud iam service-accounts add-iam-policy-binding "$runtime" --project="$project" --member="serviceAccount:$deploy_apply" --role=roles/iam.serviceAccountUser --condition=None --quiet
gcloud secrets add-iam-policy-binding stoop-metrics-pkey --project="$project" --member="serviceAccount:$bootstrap_apply" --role=roles/secretmanager.secretVersionAdder --condition=None --quiet
gcloud secrets add-iam-policy-binding stoop-metrics-pkey --project="$project" --member="serviceAccount:$bootstrap_apply" --role=roles/secretmanager.viewer --condition=None --quiet
gcloud secrets add-iam-policy-binding stoop-metrics-pkey --project="$project" --member="serviceAccount:$runtime" --role=roles/secretmanager.secretAccessor --condition=None --quiet
for ident in bootstrap-apply deploy-apply; do
  email=stoop-metrics-$ident@$project.iam.gserviceaccount.com
  gcloud storage buckets add-iam-policy-binding "gs://$bucket" --member="serviceAccount:$email" --role=roles/storage.legacyBucketReader --condition=None --quiet
done
for root in bootstrap runtime; do
  if [[ $root == bootstrap ]]; then email=$bootstrap_apply; else email=$deploy_apply; fi
  gcloud storage buckets add-iam-policy-binding "gs://$bucket" --member="serviceAccount:$email" --role=roles/storage.objectUser "--condition=expression=resource.name.startsWith('projects/_/buckets/$bucket/objects/collector/$root/'),title=stoop-metrics-$root-state" --quiet
  gcloud storage buckets add-iam-policy-binding "gs://$bucket" --member="serviceAccount:$plan" --role=roles/storage.objectViewer "--condition=expression=resource.name=='projects/_/buckets/$bucket/objects/collector/$root/default.tfstate',title=stoop-metrics-$root-plan-state" --quiet
done
```

### 6. Bind WIF last, set variables, verify

WIF binding commands run after all other grants. Existing bindings may already be usable when setup is rerun:

```bash
for ident in bootstrap-apply deploy-apply plan; do
  email=stoop-metrics-$ident@$project.iam.gserviceaccount.com
  member=principalSet://iam.googleapis.com/$pool_resource/attribute.stoop_identity/$ident
  gcloud iam service-accounts add-iam-policy-binding "$email" --project="$project" --member="$member" --role=roles/iam.workloadIdentityUser --condition=None --quiet
done
gh variable set METRICS_GCP_PROJECT --repo "$repo" --body "$project"
gh variable set METRICS_GCP_PROJECT_NUMBER --repo "$repo" --body "$number"
gh variable set METRICS_WIF_PROVIDER --repo "$repo" --body "$provider_resource"
gh variable set METRICS_TF_STATE_BUCKET --repo "$repo" --body "$bucket"
printf '%s' "$owner_sha256" | gh secret set METRICS_OWNER_PRINCIPAL_SHA256 --repo "$repo"
```

The owner digest is derived within setup and sent on stdin; do not print it or the email. Setup checks that the repository secret is absent before writes and checks again immediately before setting it. GitHub has no create-only operation for this command: an actor who creates the secret between the final check and the write could have it replaced. Run setup as an exclusive owner operation with no concurrent secret changes. An existing secret stops setup before writes; replacement requires a separately authorized owner operation and is never performed by setup.

Setup performs a full `gcp` trust check and reads back variable values, secret metadata, environments, services and Firebase. A failure is not a successful setup. Standalone `verify` checks secret presence and the pin enforcement mechanism, but GitHub does not expose the secret value to compare with the active owner. Confirming that the stored value reaches CI and matches the owner requires a real run after separately approved activation. Verify the available evidence again with:

```bash
collector/terraform/owner-setup.sh verify "$project" "$number" "$bucket"
```

### Ancestor access and observed prerequisites

Whether this project has folder or organization ancestors is unknown. `plan` must read each ancestor IAM policy, all source organization policies and the definition of every bound role. For an organization with ancestors, an administrator can create and grant a reviewed organization custom role containing only `resourcemanager.folders.getIamPolicy`, `resourcemanager.organizations.getIamPolicy`, `iam.roles.get` and `orgpolicy.policies.list` to the plan account at the organization. This exposes those policies to the plan identity. Whether these permissions suffice is unverified. No role or grant should be created before the first preflight succeeds.

After the first preflight succeeds, and only if an organization exists and the administrator has separately approved the grant, use the following for an absent custom role. Inspect an existing role rather than overwriting it; stop if its permissions differ.

```bash
gcloud projects get-ancestors-iam-policy "$project" --format=json > "$tmp/owner-ancestors.json"
org=$(jq -er '[.[] | select(.type == "organization") | .id] | if length == 1 then .[0] else error("expected one organization") end' "$tmp/owner-ancestors.json")
gcloud iam roles list --organization="$org" --show-deleted --format=json > "$tmp/ancestor-roles.json"
# Only when stoopMetricsAncestorReader is absent:
gcloud iam roles create stoopMetricsAncestorReader --organization="$org" --title='Stoop metrics ancestor reader' --permissions='resourcemanager.folders.getIamPolicy,resourcemanager.organizations.getIamPolicy,iam.roles.get,orgpolicy.policies.list' --stage=GA --quiet
gcloud organizations add-iam-policy-binding "$org" --member="serviceAccount:$plan" --role="organizations/$org/roles/stoopMetricsAncestorReader" --condition=None --quiet
```

If the plan account does not exist yet, the owner can run the authorized setup. If final verification stops because ancestor access is absent, leave activation blocked, have the organization administrator grant the narrow reviewed role to the newly created plan account, then rerun `verify`. The preflight and CI checker reject a broader ancestor role for plan. Independently observe the read as plan without printing policies:

```bash
gcloud projects get-ancestors-iam-policy "$project" --impersonate-service-account="$plan" --format=json > "$tmp/plan-ancestors.json"
gcloud iam roles describe roles/run.admin --impersonate-service-account="$plan" --format=json > "$tmp/plan-role.json"
gcloud org-policies describe constraints/iam.disableServiceAccountKeyCreation --project="$project" --effective --impersonate-service-account="$plan" --format=json > "$tmp/plan-key-policy.json"
gcloud org-policies describe constraints/iam.disableServiceAccountKeyUpload --project="$project" --effective --impersonate-service-account="$plan" --format=json > "$tmp/plan-upload-policy.json"
gcloud org-policies list --project="$project" --impersonate-service-account="$plan" --format=json > "$tmp/plan-project-policy-list.json"
while IFS= read -r folder; do gcloud org-policies list --folder="$folder" --impersonate-service-account="$plan" --format=json > "$tmp/plan-folder-$folder-policies.json"; done < <(jq -r '.[] | select(.type == "folder") | .id' "$tmp/plan-ancestors.json")
if [[ -n ${org:-} ]]; then gcloud org-policies list --organization="$org" --impersonate-service-account="$plan" --format=json > "$tmp/plan-org-policy-list.json"; fi
```

The CLI list command is only an access check: its installed implementation can omit later pages. The trust collector uses the paginated Organization Policy API and checks every page for each scope. A successful list alone is not evidence of a complete inventory.

For a standalone project, whether project permissions alone suffice is also unverified. A failed impersonated read is a blocker, not an empty policy. It is unverified whether Firebase has granted its Admin SDK service account project-level Token Creator. If observed, stop: separately authorize removal of that exact binding, then repeat preflight. The Admin SDK may retain only its reviewed `firebase.sdkAdminServiceAgent` project role under this contract.

### Separately authorized migrations

None of these changes is made by normal setup:

* `METRICS_DEPLOYER`: inspect consumers across all branches before separately authorizing `gh variable delete METRICS_DEPLOYER --repo "$repo"`.
* A mismatched or deleted proof role: review its users and effective permissions; authorize a specific migration rather than letting setup update it.
* Provider drift: inventory and remove every binding reachable by that pool, including scopes outside this check, and wait for issued tokens to expire for at least one hour. Only after separately authorizing the migration may the owner use `gcloud iam workload-identity-pools providers update-oidc` with the reviewed mapping and condition, then rerun preflight. Do not assume this check enumerates every external binding.

  After those prerequisites, with the reviewed `mapping` and `condition` from phase 4 in the owner session, the separately authorized provider migration command is:

  ```bash
  gcloud iam workload-identity-pools providers update-oidc "$provider" --project="$project" --location=global --workload-identity-pool="$pool" --issuer-uri=https://token.actions.githubusercontent.com --allowed-audiences= "--attribute-mapping=$mapping" "--attribute-condition=$condition" --quiet
  ```
* Retired identities: inventory their grants, policies and keys across accessible scopes; separately authorize the exact removals. Their existence alone is not evidence of safety.
* An Admin SDK Token Creator grant, if observed: separately authorize removing only the exact unconditional project binding. The following requires exactly one matching Admin SDK account and a matching binding; it refuses ambiguous inventory.

  ```bash
  gcloud iam service-accounts list --project="$project" --format=json > "$tmp/sdk-accounts.json"
  adminsdk=$(jq -er --arg project "$project" '[.[] | .email | select(startswith("firebase-adminsdk-") and endswith("@" + $project + ".iam.gserviceaccount.com"))] | if length == 1 then .[0] else error("expected one Admin SDK account") end' "$tmp/sdk-accounts.json")
  gcloud projects get-iam-policy "$project" --format=json > "$tmp/sdk-project-policy.json"
  jq -e --arg member "serviceAccount:$adminsdk" 'any(.bindings[]; .role == "roles/iam.serviceAccountTokenCreator" and .condition == null and any(.members[]; . == $member))' "$tmp/sdk-project-policy.json" >/dev/null
  gcloud projects remove-iam-policy-binding "$project" --member="serviceAccount:$adminsdk" --role=roles/iam.serviceAccountTokenCreator --condition=None --quiet
  ```

### Activation gates: budget, logs and public auth routes

Claim and delete are controlled by `auth_routes_accepted`, which defaults to false and is plan-locked. While disabled, both return the same empty, `no-store` 410 before method, credentials, verification, quota, datastore or body handling. With all five switches off, the first deployment has no writable route. Independent review of this containment is required before public activation. STOOP-DELETE-01 and STOOP-LIMIT-01 remain open for any future enablement, and retained rows must not be assumed absent.

Also verify the owner has configured the intended $25 budget alert, project filter and notification recipients (STOOP-BUDGET-01). An alert is not a cap. Read the linked billing account and budgets privately:

```bash
billing_account=$(gcloud billing projects describe "$project" --format='value(billingAccountName)')
[[ "$billing_account" == billingAccounts/* ]]
gcloud billing budgets list --billing-project="$project" --billing-account="${billing_account#billingAccounts/}" --format=json > "$tmp/budgets.json"
```

#### STOOP-LOGS-01: prerequisite before first deploy

Before the main push that starts the first deploy, inventory and read back the project, folder and organization sinks, their destinations and `_Default` bucket retention. The direct Cloud Run and Firebase Hosting routes are public on first deploy. After bootstrap creates the site, verify Firebase Hosting `webrequests` logging before re-running the runtime jobs that the readiness gate stopped. Review aggregated sinks, filters and exclusions, and determine every destination that can store or export request logs and its retention.

Confirm the complete project ancestry from Resource Manager, including whether the project has no folder or organization. Obtain a complete, paginated sink inventory at every applicable scope, list log buckets in every location, and inspect retention at each receiving destination. Inspect the [Cloud Logging integration](https://firebase.google.com/docs/hosting/web-request-logs-and-metrics#link_to_cloud_logging_and_monitor_your_data_usage) to establish which Hosting sites export `webrequests`. If the site does not exist yet, verify its configuration and destinations after bootstrap and before the runtime deploy. An empty request-log sample does not prove requests are unlogged. If any scope, inventory, destination or retention cannot be verified, do not start the runtime deploy.

An integration that shows the first-run **Get started** onboarding wizard, rather than an existing product-export configuration, satisfies the Hosting configuration check as un-onboarded. Do not finish the wizard during verification.

The commands below collect evidence for that review. Successful commands alone do not establish that every page was inventoried, that all destination retention is acceptable, or that Hosting logging is disabled.

```bash
gcloud projects get-ancestors-iam-policy "$project" --format=json > "$tmp/ancestors.json"
jq -e --arg project "$project" --arg number "$number" '
  type == "array" and
  all(.[]; (.type == "project" or .type == "folder" or .type == "organization") and
    (.id | type) == "string" and (.id | test("^[A-Za-z0-9-]+$"))) and
  ([.[] | select(.type == "project")] | length == 1) and
  any(.[]; .type == "project" and (.id == $project or .id == $number)) and
  ([.[] | [.type, .id] | join(":")] | length == (unique | length))
' "$tmp/ancestors.json" >/dev/null
jq -r '.[] | select(.type == "folder") | .id' "$tmp/ancestors.json" > "$tmp/folders"
jq -r '.[] | select(.type == "organization") | .id' "$tmp/ancestors.json" > "$tmp/organizations"
gcloud logging sinks list --project="$project" --format=json > "$tmp/project-sinks.json"
gcloud logging buckets list --project="$project" --format=json > "$tmp/log-buckets.json"
while IFS= read -r folder; do gcloud logging sinks list --folder="$folder" --format=json > "$tmp/folder-$folder-sinks.json"; done < "$tmp/folders"
while IFS= read -r org; do gcloud logging sinks list --organization="$org" --format=json > "$tmp/org-$org-sinks.json"; done < "$tmp/organizations"
for inventory in "$tmp"/project-sinks.json "$tmp"/folder-*-sinks.json "$tmp"/org-*-sinks.json; do
  [[ -f $inventory ]] || continue
  jq -e 'type == "array" and all(.[]; (.name | type) == "string" and (.destination | type) == "string")' "$inventory" >/dev/null
done
jq -e 'type == "array" and any(.[]; (.name | strings | endswith("/buckets/_Default")) and (.retentionDays | type) == "number")' "$tmp/log-buckets.json" >/dev/null
gcloud logging read 'logName:"firebasehosting.googleapis.com%2Fwebrequests"' --project="$project" --limit=1 --format=json > "$tmp/hosting-webrequests.json"
jq -e 'type == "array"' "$tmp/hosting-webrequests.json" >/dev/null
```

Ordinary report intake (`reports_accepted`) is enabled by default and is the only switch that is on. Developer reports, totals reads, badge reads and auth routes default off and are plan-locked off, and shared passes stay disabled. The plan checker requires reports and totals off on service creation or replacement, so intake is only ever changed by an update to the existing service. Reports do not need reads: a report is stored as a job document (35-day expiry), and only a totals or badge read folds jobs into the aggregate. With reads off the data accumulates as job documents, readable in the Firestore console, and no aggregate is built. Turning reads on is a separate reviewed change that removes the check-plan lock. Badge privacy controls, separate refresh capacity and log-sink inventory remain gates for badge activation (STOOP-READ-01, STOOP-LOGS-01; [issue 194](https://github.com/jwaldrip/stoop/issues/194)).

Report intake requires a GitHub Actions OIDC token with audience `https://metrics.stoop.build/v1/reports`, repository ID `1461965814`, owner ID `43164`, a main-branch push, and either the CI workflow or the Collector reusable deploy proof workflow. The CI workflow grants token permission only to `lint_main`; the Collector caller and reusable workflow are both pinned. Other repositories, refs and workflows are refused before report quotas or storage. Wildcard admission requires a separately reviewed policy and a shared durable global cap.

### 7. Activate, verify deployment and read back DNS

The push to `main` runs plans and applies with no approval pause. Before the main push that starts the first deploy, complete the budget, available log inventory, trust and independent review gates. On a first deploy, bootstrap creates the Hosting site and domain, and the readiness gate then stops the run; verify Hosting logging and domain readiness in that stop. Never dispatch the release workflow from a workstation.
Plan previews list changed resource addresses and attribute names without values; failures report redacted diagnostics, and post-apply drift is listed in the step summary.

Set `rollout_pr` to the reviewed rollout PR number. For the first deployment, use the all-off baseline PR, not an earlier rollout whose merge was superseded. The merge OID, not the current main tip, selects the run. If the merge was superseded, stop and review the later change before using its run. A main push must change a collector input to run both collector gates and reach release; a successful workflow that skipped release is not a deployment.

```bash
: "${rollout_pr:?set to the reviewed rollout PR number}"
gh pr view "$rollout_pr" --repo "$repo" --json state,mergeCommit > "$tmp/rollout-pr.json"
jq -e '.state == "MERGED" and (.mergeCommit.oid | type == "string" and test("^[0-9a-f]{40}$"))' "$tmp/rollout-pr.json" >/dev/null
main_sha=$(jq -r '.mergeCommit.oid' "$tmp/rollout-pr.json")
export main_sha
run_id=$(gh run list --repo "$repo" --workflow collector.yml --branch main --limit 100 --json databaseId,headSha,event --jq '.[] | select(.headSha == env.main_sha and .event == "push") | .databaseId' | head -n 1)
[[ "$run_id" =~ ^[0-9]+$ ]]
gh run view "$run_id" --repo "$repo" --json headSha,status,conclusion,jobs,url | jq -e --arg sha "$main_sha" '.headSha == $sha'
```

When the bootstrap job is required, it applies its plan without a pause; read the plan summary in the run. On a first deployment it creates the Hosting custom domain, and `plan_runtime` then stops at `Require ready DNS and certificate` until DNS and the certificate are active. On later deployments the bootstrap job may be skipped and the gate passes at once. The proof job contacts the public domain after deployment, which is why readiness is enforced before the runtime deploys.

Read the domain's requested records and compare them with authoritative DNS:

```bash
gh run view "$run_id" --repo "$repo" --json headSha,status,conclusion,jobs,url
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
if jq -e '.hostState == "HOST_ACTIVE" and .ownershipState == "OWNERSHIP_ACTIVE" and .cert.state == "CERT_ACTIVE" and ((.issues // []) | length == 0)' "$tmp/domain.json" >/dev/null; then echo 'DNS and certificate ready'; else echo 'STOP: DNS or certificate is not ready; the runtime deploy stops at the readiness gate.' >&2; fi
```

Use the DNS owner's approved change path for exactly the records in `requiredDnsUpdates`; do not invent record values. Repeat the domain and DNS readback until it prints `DNS and certificate ready`, then re-run the failed jobs of the run in the Actions UI. The gate passes and the runtime deploys.

```bash
gh run watch "$run_id" --repo "$repo" --exit-status
gh run view "$run_id" --repo "$repo" --json headSha,conclusion,jobs,url | jq -e --arg sha "$main_sha" '.headSha == $sha and .conclusion == "success" and any(.jobs[]; .name == "release / deploy" and .conclusion == "success") and any(.jobs[]; .name == "release / proof" and .conclusion == "success")'
gcloud run services describe stoop-metrics --project="$project" --region=us-central1 --format=json
gcloud firestore fields ttls list --project="$project" --database='(default)' --format=json
gcloud artifacts docker tags list "us-central1-docker.pkg.dev/$project/collector/stoop-metrics" --project="$project" --format=json
curl --silent --show-error --include -H 'Origin: https://stoop.build' https://metrics.stoop.build/v1/totals
```

Record the exact run, merge OID, serving revision, image digest and traffic split; confirm the digest matches the successful deploy's image output and 100% of traffic serves the revision. The proof uses a fresh Firebase Hosting `__session` cache key when reads are off, so its 410 tests the uncached route; the canonical URL can still return a previously cached 200 for up to 600 seconds. Track that expiry separately. While auth routes are disabled, the proof verifies both routes return 410 and skips the claim flow without minting a token. A 410 does not prove data collection. Badge IDs come only from an authenticated claim; never invent one for a probe.

If the first public proof already failed, treat the deployed revision as unverified. Revert to a known-good revision through the reviewed CI path before investigating. On the first deployment there may be no previous collector revision: reverting the workflow's activation guard alone does not withdraw the deployed service. Keep all switches off and arrange a reviewed CI change that contains public serving before retrying; the current rail has no automatic first-deployment withdrawal. Read the failed run and serving revision without modifying them:

```bash
gh run view "$run_id" --repo "$repo" --json headSha,conclusion,jobs,url
gcloud run services describe stoop-metrics --project="$project" --region=us-central1 --format=json > "$tmp/serving.json"
jq '{metadata: {name: .metadata.name, labels: .metadata.labels}, status: .status}' "$tmp/serving.json"
```

After containment and DNS readiness, restore through a reviewed main-branch change and observe its new run. If the same commit still serves and the owner has contained the failure without changing it, use the Actions UI to re-run the failed dispatcher jobs, then read the same run with `gh run watch "$run_id" --repo "$repo" --exit-status`. A new serving commit needs its own main-branch run and proof; rerunning proof for an older commit does not verify it.

### 8. Start or stop CI reporting

Intake is enabled by the reviewed change that made `reports_accepted` default true; the deploy applies it to the existing service. Only repository ID `1461965814` (jwaldrip/stoop) can report, so customer repositories cannot. stoop's own CI sends nothing until the owner sets `METRICS_CI_REPORT` to `on`. Reporting jobs have token permission only on default-branch pushes. The first real report comes from the `fmt and clippy (Linux main)` job of `ci.yml` on a push to `main`: with `METRICS_CI_REPORT=on` the job runs with `STOOP_REPORT=end`, its last step `stoop report` requests an OIDC token with audience `https://metrics.stoop.build/v1/reports` and POSTs the job's counters and a project identifier to that URL, and the collector stores one job document, keyed by a hash of the repository ID and check-run ID, in the `jobs` collection of the `stoop-metrics` Firestore database. The Collector workflow never sets `STOOP_REPORT` to send; its proof job is admitted by the policy only so that its deliberately invalid requests reach validation.

This change modifies the plan checker, so preflight runs `production-bootstrap` again even when its plan is a no-op. It applies without a pause, and the runtime deploy follows the readiness gate and updates the service in place. The proof job then runs in the enabled mode. It never sends a valid report. Each of these must be refused as unauthenticated (401): a token for the wrong audience, a token with a broken signature, and genuine tokens whose claims were rewritten to name a foreign repository, a feature branch with a pull-request event, and a foreign workflow. With the genuine token it also checks a wrong media type (415), an oversized body (413) and an invalid body (400), so the approved proof identity must pass the repository and workflow policy to reach validation. A correctly signed token from a foreign repository, owner, event, branch or workflow is refused with 410 before quota and storage; that is proved by the collector's unit tests with the production policy values, not live, because the proof job cannot obtain a signed foreign token. Keep `METRICS_CI_REPORT` unset through the deploy and its proof; enabling it is a separate owner action after proof.

Cloud Run is configured for at most two instances; each instance allows 60 report requests per repository per minute and 300 overall per minute. With two continuously running instances, that repository limit permits a nominal 172,920 requests over 24 hours including the initial bucket, or at most 518,760 document writes if each creates a job with three writes. These process-local limits are not a durable fleet-wide quota: restarts, overlapping revisions and scaling behavior can raise the actual total. Updates can write one document. The 20,000-new-job daily count check can overshoot under concurrency and does not cap updates, reads, retries, or total billing. Review the $25 budget alert and recipients; it is not a spending cap.

```bash
gh variable set METRICS_CI_REPORT --repo jwaldrip/stoop --body on
gh variable get METRICS_CI_REPORT --repo jwaldrip/stoop
```

After the opt-in, observe the next legitimate `lint_main` report in its GitHub Actions run and check the collector's aggregate accepted-CI log counter and the corresponding Firestore job ledger record using its check-run identity. Only then is direct reporter admission proven. The deployment proof uses the reusable Collector workflow and does not prove the direct lint token's claim shape. If the report is refused or no corresponding record is found, leave admission unverified and stop the opt-in before diagnosing.

Observed on 2026-12-11: the `fmt and clippy (Linux main)` job of run 48834043489 (commit `4a9b0199`) printed `stoop: metrics: sent to https://metrics.stoop.build/v1/reports`, which the client prints only after the collector answered a real OIDC-token request with a 2xx. The Firestore job record and the accepted-CI log counter were not read in that check, so those two readbacks remain the proof of record.

To stop CI reporting, remove the opt-in and read back the complete repository variable list:

```bash
gh variable delete METRICS_CI_REPORT --repo jwaldrip/stoop
gh api 'repos/jwaldrip/stoop/actions/variables?per_page=100' > "$tmp/variables.json"
jq -e '.total_count == (.variables | length) and all(.variables[]; .name != "METRICS_CI_REPORT")' "$tmp/variables.json"
```

## Spending and containment

The owner is responsible for configuring and handling the $25 alert. It is an alert, not a hard spending cap. Cloud Run is public at its `run.app` address because Firebase Hosting rewrites require ingress `ALL`. The per-instance request limits and maximum instance count limit load; they do not make requests free. Scheduled requests also continue unless the owner changes the schedule through the approved deployment path.

The runtime Terraform switches are `reports_accepted`, `developer_reports_accepted`, `reads_accepted`, `badge_reads_accepted`, and `auth_routes_accepted`. Only `reports_accepted` defaults to `true`; the other four default to `false` and are plan-locked off. `reads_accepted` gates uncached totals; `badge_reads_accepted` gates uncached badges. Disabled claim and delete routes return an empty, `no-store` 410 before authentication, rate limits, datastore access or body reads. A disabled report switch returns 410 for that class. A disabled read returns an empty, `no-store` 410 for cache misses before a Firestore read. A fresh in-process cache hit can still be served while reads are disabled. A new Cloud Run revision starts with an empty process cache.

Firebase Hosting's CDN can continue serving prior cached responses after the read switch changes: badge responses advertise up to 3,600 seconds and JSON totals up to 600 seconds. A disabled uncached read returns `no-store`. Scheduler requests to `/v1/totals` can receive 410 while reads are disabled. If reads remain disabled beyond the 35-day job retention period, the aggregate can retain unverified days in `since_launch` when the expired jobs can no longer be reconciled.

To stop intake, merge a main-descendant change setting `reports_accepted` to false through the protected production rail, and verify the new revision has 100% of traffic and reports and uncached totals return 410 on all three origins. Stop the CI reporting opt-in as described above so new jobs do not queue report attempts. Allow in-flight requests to drain. A `rollback-<digest>` tag retains an image but does not move traffic. Cached totals can remain available for up to 600 seconds. An all-off revert does not remove prior data, provider logs or public ingress; contain logging failures at the receiving sink or Hosting integration. If public withdrawal is needed, a separately reviewed plan must permit restricted ingress and verify each route.

The request-log exclusion applies only to the project's `_Default` sink. It does not apply to other project sinks, folder or organization sinks, or other logging charges. Check those sinks separately.

## Registry retention and rollback

Images are pushed by digest. The registry cleanup policy retains the ten most recent versions and deletes untagged versions older than seven days, subject to the registry's cleanup schedule, and keeps every tag with the `serving`, `rollback` or `candidate` prefix. The deploy identity holds `roles/artifactregistry.writer`, which can create and update tags but not delete them, and `gcloud artifacts docker tags add` deletes an existing tag before recreating it. Retention tags are therefore created once and never moved: each is named for its digest, `serving-<hex>`, `rollback-<hex>` or `candidate-<hex>`, where `<hex>` is the 64 hex digits after `sha256:`. Before pushing, the workflow tags the live digest `serving-<hex>` and `rollback-<hex>`. It tags the new digest `candidate-<hex>` before deployment and `serving-<hex>` after confirming the new digest is live. `protect-image.sh` fails closed on an unreadable listing, a duplicate tag, a tag that points at a different image, or a readback that differs from the digest. Which image serves is decided by Cloud Run traffic, never by a tag: an older image keeps its `serving-` tag after it stops serving. Tagged images are kept indefinitely, so the registry grows by one image per deploy; a cleanup policy that expires old tagged versions is a separate Terraform change. The mutable tags of the first failed deploy (`candidate`, pointing at an older image) are never read or moved and stay until removed by an administrator. Other tagged artifacts remain retained because the delete policy covers untagged images only. An interrupted run can leave an untagged unused build for cleanup. Check the deployed digest and protection tags during the first authorized rollout.

## PKEY rotation and deletion

**Do not revoke, disable, replace or destroy version 1 as a routine rotation.** Project keys are derived using the current PKEY, and `/v1/delete` currently derives only the current key. Switching keys without compatibility support would leave earlier rows outside a caller's deletion path.

Before rotation, merge and deploy a reviewed change that accepts a legacy key and makes deletion cover project keys derived from both the current and legacy secrets. It must preserve deletion for all previously written rows, including across retries. Then create a new secret version as a new resource, keep version 1 available as the legacy key, and mount the new version as current. Verify both old-key and new-key deletions in a safe test environment before changing production traffic. The owner must verify that no rows written under the old key remain before unmounting and disabling version 1. CI has no secret-version destruction permission.

The alternative is an explicit owner-approved purge of the affected `jobs` and `projects` records before revocation. A purge is destructive and must be separately authorized. Merely waiting for TTL, changing the current key, or receiving a successful delete for the new key is not proof that the old-key rows are gone.

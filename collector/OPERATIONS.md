# Collector operations

The collector deployment is dormant. Owner setup and a separate activation change are required before the workflow can create or deploy collector resources.

## Trust and approval

The caller is `.github/workflows/collector.yml` on a push to `main` in repository ID `1461965814`, owned by account ID `43164`. Its reusable workflow is `.github/workflows/collector-deploy.yml` on `main`. The workload identity provider requires both workflow references, the immutable repository subject, the push event, and the `main` ref. It uses the default audience and the GitHub issuer's published signing keys.

| Job | GitHub subject | Cloud identity |
| --- | --- | --- |
| Bootstrap | `environment:production-bootstrap` | `stoop-metrics-bootstrap` |
| Deploy | `environment:production` | `stoop-metrics-deploy` |
| Preflight and proof | `ref:refs/heads/main` | `stoop-metrics-proof` |

Both environments require reviewer ID `43164`, administrator bypass disabled, and a single allowed branch, `main`. The bootstrap and deploy jobs each need their environment approval. These controls do not prove that a separate person approved a run; independent approval requires separately held reviewer credentials.

The bootstrap identity has Firestore owner access and can change rules. The deploy identity cannot directly access the secret in IAM, but it can deploy code running as the runtime identity and thereby read the key and collector data. Hosting administration and Cloud Run administration also give it powers outside Terraform's deletion guards. The proof identity has read-only inspection roles. The runtime identity has Firestore user access conditioned on the `(default)` database and access to the secret, with no IAM administration.

The workload identity pool must have exactly one provider. An additional provider could issue the same mapped identity. The trust check rejects extra providers, custom audiences, uploaded signing keys and user-managed service account keys. Its IAM checks cover the four identity policies, the project, the secret and, when supplied, the state bucket. Owner verification also checks ancestor IAM policies. Other resource-level grants and indirect group memberships need separate review.

## Owner setup and activation

The owner runs the setup from the checked-out repository with the state bucket name in `STATE_BUCKET`. The bucket must already have uniform bucket-level access, versioning and public access prevention enforced. The script checks the project number and the repository's immutable OIDC subject settings. It uses the owner's existing Google Cloud and GitHub credentials.

```bash
collector/terraform/owner-setup.sh print stoop-metrics 423865385875 "$STATE_BUCKET"
collector/terraform/owner-setup.sh apply stoop-metrics 423865385875 "$STATE_BUCKET"
collector/terraform/owner-setup.sh verify stoop-metrics 423865385875 "$STATE_BUCKET"
```

`print` only prints a commented command inventory and branch conditions. The inventory includes mutually exclusive alternatives and must not be executed as a batch. Review it before running the single `apply` invocation. `apply` enables the required APIs, initializes Firebase if needed, creates or updates the approved identity resources and grants, configures both environments and repository variables, then runs readback. It does not create a secret payload. If GitHub does not retain `can_admins_bypass: false`, disable administrator bypass for the named environment in GitHub settings and rerun; the script fails until readback confirms it. If an API call fails or an existing pool contains another provider, setup stops rather than treating the failure as absence or changing the other provider. Treat an incomplete run as partially applied, inspect the reported error, and rerun after fixing it.

Review the printed commands locally. The bucket value and any other private configuration belong outside public PR text and logs. Do not publish billing identifiers or notification addresses.

After owner setup and verification, activate only through a separately approved change removing the dormant guard from the collector caller. The workflow applies bootstrap and runtime resources under separate state prefixes, `collector/bootstrap/` and `collector/runtime/`. Approve each protected job only after reviewing its run and intended revision. A green inactive PR is not proof that Google Cloud or GitHub accepted the setup. The first authorized run must establish that the OIDC claims, IAM conditions, APIs, image push and read-only proof work on the deployed revision.

## Spending and containment

The owner is responsible for configuring and handling the $25 alert. It is an alert, not a hard spending cap. Cloud Run is public at its `run.app` address because Firebase Hosting rewrites require ingress `ALL`. The per-instance request limits and maximum instance count limit load; they do not make requests free. Scheduled requests also continue unless the owner changes the schedule through the approved deployment path.

The runtime Terraform switches are `reports_accepted`, `developer_reports_accepted`, and `reads_accepted`. Both report switches default to `false`; reads default to `true`. Change switches through a reviewed deployment and verify the resulting revision and outputs. Disable the relevant report switch to return 410 for that report class. Disable reads to return an empty, `no-store` 410 for cache misses before a Firestore read. A fresh in-process cache hit can still be served while reads are disabled. A new Cloud Run revision starts with an empty process cache.

Firebase Hosting's CDN can continue serving prior cached responses after the read switch changes: badge responses advertise up to 3,600 seconds and JSON totals up to 600 seconds. A disabled uncached read returns `no-store`. Scheduler requests to `/v1/totals` can receive 410 while reads are disabled. If reads remain disabled beyond the 35-day job retention period, the aggregate can retain unverified days in `since_launch` when the expired jobs can no longer be reconciled.

The request-log exclusion applies only to the project's `_Default` sink. It does not apply to other project sinks, folder or organization sinks, or other logging charges. Check those sinks separately.

## Registry retention and rollback

Images are pushed by digest. The registry cleanup policy retains the ten most recent versions and deletes untagged versions older than seven days, subject to the registry's cleanup schedule. The mutable `serving`, `rollback`, and `candidate` tags protect the current, prior and in-flight digests. Before pushing, the workflow points `serving` and `rollback` to the live digest. It tags the new digest `candidate` before deployment and moves `serving` after confirming the new digest is live. Other tagged artifacts remain retained because the delete policy covers untagged images only. An interrupted run can leave an untagged unused build for cleanup. Check the deployed digest and protection tags during the first authorized rollout.

## PKEY rotation and deletion

**Do not revoke, disable, replace or destroy version 1 as a routine rotation.** Project keys are derived using the current PKEY, and `/v1/delete` currently derives only the current key. Switching keys without compatibility support would leave earlier rows outside a caller's deletion path.

Before rotation, merge and deploy a reviewed change that accepts a legacy key and makes deletion cover project keys derived from both the current and legacy secrets. It must preserve deletion for all previously written rows, including across retries. Then create a new secret version as a new resource, keep version 1 available as the legacy key, and mount the new version as current. Verify both old-key and new-key deletions in a safe test environment before changing production traffic. The owner must verify that no rows written under the old key remain before unmounting and disabling version 1. CI has no secret-version destruction permission.

The alternative is an explicit owner-approved purge of the affected `jobs` and `projects` records before revocation. A purge is destructive and must be separately authorized. Merely waiting for TTL, changing the current key, or receiving a successful delete for the new key is not proof that the old-key rows are gone.

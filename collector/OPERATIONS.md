# Collector operations

The main-branch deployment rail runs for pushes that change collector inputs after its tests pass. Owner setup alone does not deploy it.

## Shared passes setup

The [hosted pass service](https://stoop.build/docs/ci.html#managed-passes) is in public beta. To use it, configure only your CI; a project it does not admit uses the local store. The following infrastructure steps are for operators running their own service.

Use a Google Cloud project you control. The service stores the pass index in Firestore and verified proofs, path lists, files and replay logs in a private Cloud Storage bucket. Use the service and CLI from the same release (0.19.0 or newer). You do not need the metrics collector or its repository setup script.

Provision these resources in your project's infrastructure pipeline:

1. Enable Cloud Run, Firestore, Cloud Storage, IAM Credentials and Artifact Registry. Build `collector/Dockerfile` with `collector/` as its context. Push the Linux image to your registry and pass its immutable digest to the module below.
2. Create the Native mode `(default)` Firestore database in `us-central1`. Enable TTL on `expire_at` for the `pathsets`, `passes` and `reservations` collection groups. Create the `passes` collection index from [indexes.json](internal/store/firestore/indexes.json): `content` ascending, `pathset` ascending, `expire_at` descending. Wait for the index to become ready.
3. Create `PROJECT_ID-passes` in `us-central1` with uniform bucket access and public access prevention. Disable soft delete and versioning. Apply [both lifecycle rules](terraform/passes/lifecycle.json) so staging objects expire after one day and verified objects expire eight days after their custom time.
4. Create `stoop-metrics-passes-run@PROJECT_ID.iam.gserviceaccount.com`. Grant it `roles/datastore.user` on that database, `roles/storage.objectUser` on that bucket and `roles/iam.serviceAccountTokenCreator` on itself. Give your Cloud Run deployer permission to deploy the image and `roles/iam.serviceAccountUser` on this runtime account.
5. Use [the passes module](terraform/passes/main.tf) directly from your own Terraform root with the Google provider. The example assumes the Stoop source is checked out at `./stoop`. Define the project inputs in your own pipeline. Start with `enabled = false`, then enable after checking the service address and the allowlist.

```hcl
module "passes" {
  source         = "./stoop/collector/terraform/passes"
  project_id     = var.project_id
  project_number = var.project_number
  image          = var.image_digest
  commit_sha     = var.source_commit
  enabled        = false
  repositories   = var.repositories
  ci_issuers     = var.ci_issuers
}

output "pass_origin" { value = module.passes.origin }
```

Supply `repositories` and `ci_issuers` as input values, for example in a `.tfvars` file. Keep only the projects and providers you use. GitHub needs no issuer entry. Use `ci_issuers = {}` for GitHub alone. With direct service configuration the corresponding variables are `PASSES_REPOSITORIES` (keys mapped to byte quotas or `null`) and `PASSES_PROVIDERS` (JSON objects as below).

Set `idle_days` in the passes module or `PASSES_IDLE_DAYS` directly on the service to a whole number from 1 through 7. Self-hosted deployments default to 7.

```hcl
ci_issuers = {
  gitlab    = { issuer = "https://gitlab.example.com" } # or issuers = ["https://...", "https://..."]
  circleci  = { org_id = "12345678-1234-1234-1234-123456789abc" }
  buildkite = {}
}

repositories = {
  "42" = {}
  "gitlab:gitlab.example.com:42" = {}
  "circleci:12345678-1234-1234-1234-123456789abc:abcdef01-1234-1234-1234-123456789abc:github.com~owner~repo" = {}
  "buildkite:12345678-1234-1234-1234-123456789abc:abcdef01-1234-1234-1234-123456789abc" = {}
}
```

Keys are provider-scoped and must match a configured issuer or organization. GitLab instances come only from this list, never from a token. `circleci = {}` accepts CircleCI's root issuer (`--root-issuer`) for any organization. With `org_id` it accepts that organization's tokens from either issuer. A CircleCI key ends with the repository the job checked out, host and path with `~` for each `/`, taken from the token's `checkout-source` claim (V2 and V3 tokens carry it). A forked build carries the upstream project's identity and its own checkout source, so it gets its own key and cannot reach the upstream passes. Keys without the source are no longer accepted, so add it to existing `circleci:` entries before upgrading. Each key has its own storage namespace. All tokens must have an audience equal to `PASSES_ORIGIN`. GitLab jobs declare `id_tokens` with `aud: <origin>`. CircleCI's default token has the organization as its audience, so mint a custom audience with `circleci run oidc get --claims '{"aud":"<origin>"}'`. Buildkite jobs request one with `buildkite-agent oidc request-token --audience <origin>`. Put the token in `STOOP_PASS_TOKEN` for the relay, and do not print it. See the [GitLab ID token](https://docs.gitlab.com/ci/secrets/id_token_authentication/), [CircleCI custom claims](https://circleci.com/docs/guides/permissions-authentication/oidc-tokens-with-custom-claims/), and [Buildkite OIDC](https://buildkite.com/docs/agent/cli/reference/oidc/) references.

A token that verifies can still be refused with HTTP 403 `{"refusal":"untrusted"}`. GitHub jobs may write passes only when their event is `push`, `merge_group`, `workflow_dispatch`, `repository_dispatch`, `schedule`, `release`, `create`, `delete`, `deployment`, `deployment_status`, `pull_request`, `pull_request_review` or `pull_request_review_comment`. Any other event, such as `pull_request_target`, `issue_comment` or `workflow_run`, reads passes and does not write them. GitHub tokens name no head repository, so the service relies on GitHub giving a fork's pull request no identity token. Do not enable "Send write tokens to workflows from fork pull requests" on a private repository that shares passes. A Buildkite job whose branch holds a colon, which is how Buildkite names fork branches, or whose token names no branch, reads and does not write. Keep that prefix setting on for pipelines that build forks. A GitLab job whose `job_project_id` or `source_project_id` differs from its `project_id` runs another project's code and gets nothing.

The verifier accepts RS256 and discovers the provider's keys from its configured issuer. GitLab's [discovery document](https://gitlab.com/.well-known/openid-configuration) publishes `/oauth/discovery/keys`. CircleCI's organization-specific discovery document is at `https://oidc.circleci.com/org/<org-id>/.well-known/openid-configuration` and publishes an organization-scoped JWKS URL. [Buildkite's discovery document](https://agent.buildkite.com/.well-known/openid-configuration) publishes `/.well-known/jwks`. The existing GitHub verifier uses the key URL published in [GitHub's discovery document](https://token.actions.githubusercontent.com/.well-known/openid-configuration). These documents advertise RS256.

Set `STOOP_PASS_URL` in CI to the exact `pass_origin` output. Cloud Run accepts requests at the public origin. The service checks the signed identity, audience and allowlist. An unauthenticated `POST /v1/pathsets` should return 410 before you enable it and 401 once enabled. For the first trusted check, look for a confirmed upload at flush, then run the same check on a clean runner and check for a shared hit and the original output. If you need to stop sharing, turn `enabled` off in your pipeline. Keep the bucket private even when the service is off.

### Open admission, deny list and job sessions

These settings are off unless you set them.

- `admission = "open"` (`PASSES_ADMISSION`) also admits any project whose token verifies, without listing it. Each gets 1 GiB of uploads over the current and previous nine UTC dates. Listed keys keep their own terms. `open_daily_bytes` (`PASSES_OPEN_DAILY_BYTES`) is required with it and caps the uploads of all unlisted projects together per UTC date.
- Unlisted projects also have daily ceilings, for each project and for all of them together; see [Usage and limits](#usage-and-limits). A request past one gets 429 `{"refusal":"quota"}`, and the client runs without shared passes.
- An unlisted project has two request limits, each 10 per second with a burst of 60: one for skip notices (`/v1/passes:use`), which can write to Firestore and extend how long files are kept, and one for everything else. Budget it as up to 20 requests per second.
- `open_daily_bytes` counts upload reservations on the date they are made, not bytes received. A signed upload stays valid for five minutes, so authorizations made just before midnight UTC can upload after it, on top of the next date's ceiling. Each upload's exact size is still signed, so reserved bytes bound stored bytes.
- `deny` (`PASSES_DENY`, comma-separated keys) refuses a project even when it is listed, with the same 404 as an unlisted one. A `circleci:<organization ID>:<project ID>` entry refuses every source that project builds.
- `job_audience` (`PASSES_JOB_AUDIENCE`) accepts a second token audience and serves `POST /v1/session`, which the Stoop-hosted service uses. A session from a job that may write pins the project's source repository, stored in the Firestore document `tenants/<key>`. A later session naming another source gets 403 `{"refusal":"source"}`. After a Buildkite pipeline or GitLab project moves, delete that document to pin it again. A read-only job's session pins nothing.
- A session states who holds the pass key: `{"custody":"customer"}` when the job has `STOOP_SECRET_KEY`, else `{"custody":"none"}`, plus `source` on Buildkite only. It answers `{"tenant":..., "custody":"customer"}` or `{"tenant":..., "custody":"stoop", "key":...}`, or 403 with refusal `source`, `custody` or `untrusted`. Once a tenant says `customer`, the service never gives it a key and deletes any it held.
- `key_release` (`PASSES_KEY_RELEASE`, with the job audience and sealing) gives a public project without its own key a random key per tenant, stored in `tenants/<key>` and returned only by the session. `key_release_providers` (`PASSES_KEY_RELEASE_PROVIDERS`) narrows the providers, `github,gitlab,circleci,buildkite,bitbucket` by default. GitHub and GitLab are public when the token says so. CircleCI, Buildkite and a Bitbucket repository its token does not call private are public only when `https://<host>/<path>.git/info/refs` answers anonymously on github.com, gitlab.com or bitbucket.org. Buildkite signs no repository, so the one a job names must also hold the job's signed `build_commit`, looked up anonymously. GitHub and GitLab trust the token's visibility, so a token signed while a repository was public can still fetch the key until it expires. A read-only job never gets a key. A private project needs its own `STOOP_SECRET_KEY`.
- `PASSES_REPORTS_ACCOUNT` names the reports service's account, which alone may call `POST /v1/pins` with a Google identity token for that URL. Reports pin a Buildkite pipeline to the same `tenants/<key>` source as sessions do. The runtime stack sets it, and `REPORTS_PASSES_PINS` on the reports service, when `reports_buildkite`, both services and the session are on. Without it the reports service refuses Buildkite reports.
- While sessions are on, a Buildkite job writes only after a session settled its tenant's custody, since Buildkite signs neither a repository nor a fork flag.
- `open_quota_bytes`, `open_requests_per_second` and `max_instances` set each unlisted project's upload allowance (1 GiB over ten UTC dates), its request rate (10) and the Cloud Run instance cap (1).

### Usage and limits

The service counts every admitted tenant's use per UTC date in Firestore:

| Document | Fields |
|---|---|
| `tenants/<key>/usage/<date>` | `requests`, `operations` (work units, one being about one document read), `upload_bytes` (reserved), `download_bytes` (signed reads and response bodies) |
| `tenants/<key>/usage/stored` | `days`: bytes by the last date the bucket surely keeps them. The sum of today and later is what the tenant stores now |
| `tenants/<key>` | `provider`, `issuer` and `owner_id`: the GitHub owner, GitLab namespace or organization that the tenant's tokens name |
| `admission/open/usage/<date>` | The same counts for all unlisted tenants without a plan, together |

Counts are written every five seconds while the service serves and when it stops, so a crash loses at most that much. With more than one instance, each sees the others' counts up to a minute late.

To give one tenant its own limits, set a `plan` map on `tenants/<key>` with any of `quota_bytes` (uploads over ten dates), `requests_per_second`, `burst`, `daily_operations`, `daily_download_bytes` and `max_age_days`. An unset field keeps the tenant's default. A tenant with a plan is outside the shared ceilings. A plan does not admit a tenant: it must still be listed or covered by open admission. It takes effect within a minute. Deleting the document to pin a source again also deletes its plan.

| Unlisted tenant without a plan | Default | Setting (`open_ceilings` field) |
|---|---|---|
| Work units per date | 900,000 | `PASSES_OPEN_TENANT_DAILY_OPERATIONS` (`tenant_daily_operations`) |
| Download bytes per date | 256 MiB | `PASSES_OPEN_TENANT_DAILY_DOWNLOAD_BYTES` (`tenant_daily_download_bytes`) |
| Work units per date, all together | 9,000,000 | `PASSES_OPEN_DAILY_OPERATIONS` (`daily_operations`) |
| Download bytes per date, all together | 2 GiB | `PASSES_OPEN_DAILY_DOWNLOAD_BYTES` (`daily_download_bytes`) |
| Days an object is kept at most | 7 | `PASSES_OPEN_MAX_AGE_DAYS` (`max_age_days`) |

A contradiction is still accepted up to a tenth past a work or download ceiling. Listed tenants have no daily ceiling and no maximum age unless their plan sets one.

## Stoop-hosted operations only

The following commands refer to the Stoop project. Do not use them for a customer deployment.

**Hosted policy.** Shared passes use the existing separately scoped service, bucket and identity. The hosted service defaults off and always runs in sealed mode. `check-plan.py` permits activation only for the pinned digest of the existing repository allowlist and quotas, with the existing instance, identity and image restrictions. It allows no bucket or bucket IAM resources in either Terraform root. The deploy job checks the serving revision, image and sealed environment, and requires `POST /v1/pathsets` to return 410 with `Cache-Control: no-store` when disabled or 401 when enabled. `/healthz` is reserved by Google Frontend and does not reach the container. Setting `STOOP_PASSES_PROVISIONED` false would plan a service deletion, which the plan guard refuses.

The passes runtime starts only after the owner provisions its private bucket and identity. Run these from the repository root in the authenticated owner session:

```bash
collector/terraform/owner-setup.sh passes-print stoop-metrics 423865385875 stoop-metrics-tfstate
collector/terraform/owner-setup.sh passes-apply stoop-metrics 423865385875 stoop-metrics-tfstate
collector/terraform/owner-setup.sh passes-verify stoop-metrics 423865385875 stoop-metrics-tfstate
```

`passes-print` is read-only. `passes-apply` creates the `stoop-metrics-passes-run` service account and `stoop-metrics-passes` bucket only when absent. The bucket uses Standard storage in `us-central1`, uniform access, public-access prevention, disabled soft delete, a one-day staging lifecycle, and an eight-day verified-object custom-time lifecycle. It grants that account `roles/storage.objectUser` on the bucket and database-scoped `roles/datastore.user`. It grants `roles/iam.serviceAccountUser` to `stoop-metrics-deploy-apply` on the passes account and `roles/iam.serviceAccountTokenCreator` to the passes account on itself. It verifies these boundaries before setting the `STOOP_PASSES_PROVISIONED` repository variable. `passes-verify` checks them again. It does not read or replace the collector owner secret.

CI adds Firestore TTL policies independently of owner setup. After setup, a qualifying main-branch collector deployment creates the `stoop-passes` Cloud Run service with sharing off and verifies its revision and disabled response. Provisioning alone does not deploy the service.

For the hosted pilot, verify the signed release, the moving `v0` tag and the disabled revision before setting `STOOP_PASSES_ENABLED=true`. This repository variable defaults to false. It takes effect only on a collector deployment from `main`. Check that the serving revision uses the intended image, requires sealed objects, and returns 401 with `Cache-Control: no-store` to an anonymous lookup. Before onboarding a repository, require `Verify published managed relay read` to succeed in the downstream workflow. It uses the released binary and a fresh encrypted namespace without publishing a pass or reading any customer's key.

A version bump can publish the CLI after the service rolls out. The read-only admission check waits for the Release run on the same main commit. If publication fails or is still pending when the check stops, verify publication first, then rerun the failed admission check. Do not redeploy the service or dispatch a second release to repeat the read.

To disable sharing, set `STOOP_PASSES_ENABLED=false` and use the same deployment path. Confirm the route returns 410 with `Cache-Control: no-store`. Leave provisioning enabled.

The service trusts the job. It cannot tell stoop from other code running as the job's user. Its boundaries include verified GitHub repository claims, cross-repository isolation, the pinned allowlist, object size, create-only writes, integrity verification and expiry. In sealed mode, saved outputs and replay logs are encrypted by the client with a repository secret unavailable to the service. A repository's own authorized jobs can publish or contest its passes.

Listed repositories have no request or upload quota. The plan guard pins the same repository IDs, each with a `null` allowance, and requires the rate setting to be absent. Every upload still needs a signed reservation for a unique staging key. Each object must fit in 64 MiB.

Hosted settings are Terraform variable defaults in `collector/terraform/runtime/variables.tf`, so each change is a reviewed pull request that deploys through the same path. Sessions, GitLab.com, CircleCI, Buildkite and key release are on for the proof projects listed there; admission stays `allowlist`, so no other project is admitted by them.

| Variable | Default | Effect |
|---|---|---|
| `passes_session_accepted` | `true` | Accepts the `https://passes.stoop.build` audience and serves `/v1/session` |
| `passes_ci_issuers` | GitLab.com, CircleCI, Buildkite | Accepts jobs from these providers. The guard requires the session with it, and each listed key's provider to be on |
| `passes_repositories` | the pilot and proof projects | Admits listed keys. Changing the set needs the new digest in `check-plan.py` and `collector-deploy.yml` |
| `passes_deny` | `[]` | Refuses keys |
| `passes_admission` | `open` | `open` also admits any verified project. It needs a daily ceiling |
| `passes_open_daily_bytes` | `5368709120` | Upload bytes all unlisted projects share per UTC date. Guard maximum 10 GiB |
| `passes_open_ceilings` | `{}` | The daily ceilings and maximum age under [Usage and limits](#usage-and-limits). The guard allows lowering them, not raising them |
| `passes_open_quota_bytes` | 1 GiB | Each unlisted project's allowance over ten UTC dates. Guard maximum 10 GiB |
| `passes_open_requests_per_second` | `10` | Each unlisted project's request rate, 1 to 30 |
| `passes_max_instances` | `1` | Cloud Run instance cap, 1 to 3, and 1 while admission is open |
| `passes_key_release` | `true` | Gives listed public projects without their own key a hosted key |
| `passes_key_release_providers` | all four | Providers whose public projects may get one |

Admission is open, with a 5 GiB daily ceiling; set `passes_admission` to `allowlist` to close it. See the open admission cost under Spending and containment.

Released clients use the `run.app` audience, which stays accepted whatever these settings are. To roll one back, revert it and deploy.

On a self-hosted service, both controls are optional. To keep the former defaults on upgrade, set `requests_per_second = 10` and `quota_bytes = 1073741824` for each repository that needs a byte allowance. Omitting the rate or the allowance now removes that restriction.

- Set `requests_per_second` or `PASSES_REQUESTS_PER_SECOND` to an integer from 1 through 30 to share a 60-request burst between reads and writes per repository. Skip notices then have a separate bucket at 10 per second. A request can reserve a refill up to one second ahead, or two seconds for a contradiction. The service returns HTTP 429 when it cannot reserve a slot.
- Set a positive `quota_bytes` per repository or a positive integer value in `PASSES_REPOSITORIES` to charge each reservation at least 64 KiB. Charges cover the current and previous nine UTC dates, even if an upload never finishes. A `null` value admits the repository without counting bytes. An absent key denies access.

The managed service stops serving a pass after five days without a skip, even while Firestore is still waiting to delete the record. The clock starts at publication. A reported shared command skip or GitHub job omission can extend it to the earlier of the new idle deadline and seven days from first publication. A lookup, duplicate publication or local skip does not extend the pass. A lost notice can cause a later run to miss the cache. Older clients do not send notices. Contradictions retain their full protection.

Passes published before the upgrade keep their existing deadline. Starting with 0.21.5, the relay sends up to 8,192 object references per publication. Larger sets still publish without a reference list. If any retained producer lacks a complete list, or a referenced file is missing, the service keeps the previous deadline rather than extending a pass beyond its files.

On a successful GitHub replay, the sealed relay can send `replay: true` with a use notice. The service keeps up to 16 recent reuse records on the winning pass. Each identifies the job that reused the pass, without replacing the original producer or resetting its lifetime. The planner matches a replay to the command in that job's encrypted receipt. Neither record alone authorizes an omission.

The sealed service accepts a job receipt at `POST /v1/receipts`. GitHub's verified identity supplies the repository, run, attempt, check and checkout. The first write fixes the encrypted record for that job. A different payload cannot replace it. The `passes` collection group's `expire_at` policy removes receipts after seven days. Reads enforce expiry even if deletion lags.

`POST /v1/receipts:batchGet` reads up to 256 jobs from the caller's repository. The managed planner checks GitHub's final job and step results separately. It does not fetch historical job logs, even if the service is unavailable. Deploy the service before upgrading clients. An older service or a missing record means affected checks run until a qualifying receipt exists. The optional reporting workflows still read GitHub logs.

Keep both bucket rules in place. Staging objects age out after one day. Cloud Storage removes verified objects asynchronously based on their custom time. The service sets this timestamp to cover the idle period and advances it when a live reference needs the file longer. Shared files can outlive an individual pass. Neither Firestore nor Cloud Storage guarantees immediate physical deletion.

Deploy the renewal-capable image at seven days and verify it serves all traffic before shortening the window. That gives the next deployment a safe rollback revision. To roll back the policy, restore seven days on a renewal-capable revision through CI. Never send traffic to older code that cannot renew a reused file while shortened deadlines remain in storage. If that code is necessary, disable sharing first and keep it disabled for at least eight UTC date boundaries after the last shortened write. Verify the disabled route returns HTTP 410.

An empty bucket, empty Firestore collections, and a Cloud Run service with zero instances incur no storage or idle-instance charge. Uploads, Firestore operations, request handling, and retained bytes are billed under [Cloud Storage](https://cloud.google.com/storage/pricing), [Firestore](https://cloud.google.com/firestore/pricing), and [Cloud Run](https://cloud.google.com/run/pricing) pricing. The fake GCS emulator does not validate signed URL signatures or XML precondition headers. The tests adapt the header to an emulator precondition; production GCS and IAM enforcement remain unproven until owner setup, `passes-verify`, and a live probe.

## Repository history

`ci-report` attaches its files to GitHub without contacting the history service unless a repository chooses publication. The separate `report` action still handles job counters. Neither an App installation nor a public repository turns on history.

On the Reports origin, a valid repository page without readable history serves setup and a sign-in link. The browser can show GitHub’s public Actions rows without authentication. A setup page returning 200 does not establish publication. Check the actual report rows and attempt identity. The JSON routes retain their access checks.

`GET https://reports.stoop.build/v1/totals` serves the combined public reading used by both homepages. Each window includes `planned.from` and `planned.saved_ms`. The amount is already in `saved_ms` and `net_saved_ms`. It comes from measured attempts in every published history, public or private, and uses the UTC day the attempt started. Jobs outside GitHub add to `jobs`, `jobs_skipping`, `checks`, `skipped`, `saved_ms`, `overhead_ms` and `projects`; their overhead is the share of lookup time spent on commands that weren't skipped. `timed` and `work` still cover job submissions only. The Metrics origin keeps its job-only contract. Reports returns 503 if it cannot read either source.

Provision in this order. Use the protected deployment pipelines for infrastructure changes. Do not put App keys, OAuth secrets or session keys in Git, Terraform variables or workflow output.

1. Leave `STOOP_REPORTS_PROVISIONED` unset. Preview and apply keep both routes off while reports are unprovisioned. Bootstrap creates the `reports` Firestore database, its deny-all rules and expiry policies, the `PROJECT_ID-reports` Firebase site, the custom domain and request-log exclusions. Keep the DNS change separate until the site exists. Before provisioning a new or replacement service, set the `reports_publish_accepted` and `reports_views_accepted` defaults to `false` in `collector/terraform/runtime/variables.tf`. The plan guard rejects active routes on creation and replacement.
2. In the owner's Cloud Shell, sign in to Google Cloud and GitHub. From the reviewed main commit, run `collector/terraform/owner-setup.sh reports-print PROJECT_ID PROJECT_NUMBER STATE_BUCKET` to review the changes. Use the same command with `reports-prepare` to create only the empty secret containers. If prepare or apply detects a queued or running collector workflow, retry setup after it finishes.
3. Register a GitHub App installable across accounts with read-only Actions and metadata, no webhooks, expiring user tokens and callback `https://reports.stoop.build/auth/callback`. Restrict each installation to selected repositories. Deliver the App private key to `stoop-reports-app-key`, the OAuth client secret to `stoop-reports-oauth-secret`, and 32 random bytes encoded as standard base64 to `stoop-reports-session-key`. Each must have enabled version 1. Rotation requires a reviewed update to the version references and plan checks.
4. In the same owner session, set `STOOP_REPORTS_GITHUB_APP_ID` and `STOOP_REPORTS_GITHUB_CLIENT_ID` to the public App identifiers. Run `reports-apply` with the same project arguments. Pipe one line of 1 to 100 distinct GitHub owner account IDs (`repository_owner_id`) to standard input. Use commas, no spaces and 1 to 16 decimal digits per ID with no leading zero. Keep the list out of command arguments, shell history and logs. The command creates the keyless reports-run account, checks the grants below, stores the CSV as the masked `METRICS_REPORTS_OWNERS` secret and sets `STOOP_REPORTS_PROVISIONED=true` last. Inspect any partial setup. If the secret already exists, set `STOOP_REPORTS_RESUME_SECRET=confirmed` only for an intentional replacement during recovery. Run `reports-verify` to check the bindings and secret presence. GitHub does not return the secret value. Changing a variable alone does not deploy code.
   The idle check runs again before the provisioning writes. A deployment that starts during those writes can still refuse a partial identity. Leave the trust check in place. Finish the owner verification, then check that the next collector deployment reads the completed configuration before proceeding to DNS.
5. On the next collector deployment through CI, verify the runtime serves the intended image. `POST /v1/runs`, `GET /`, `GET /example/example` and `GET /github/example/example` must give 410 and `Cache-Control: no-store` on the direct service and the reports site's `web.app` address.
6. Apply the site's requested DNS records through the DNS workflow. Before activation, require active ownership, hosting and certificate states and no domain issues. Perform the **STOOP-LOGS-01** review below for the reports site too. Request URLs can identify private repositories or contain a callback query. Inspect the project and ancestor destinations, not just the project exclusions.
7. Enable the two defaults in a separate reviewed change. The runtime workflow checks the reports domain at preview and again before apply. Deployment checks the active routes on Cloud Run, Hosting and `reports.stoop.build`. After the App has access to a repository, enable publication in its default-branch `stoop-report.yml`. For workflows that gate `publish` on `STOOP_HISTORY_ENABLED`, set that repository variable to `true`. Verify the published attempt against its source and check that a user without current Actions access cannot read a private report.

The trust check requires the keyless `stoop-metrics-reports-run@PROJECT_ID.iam.gserviceaccount.com` account only while provisioned. It gets `roles/datastore.user` under condition `stoop-reports-database` with `resource.name=='projects/PROJECT_ID/databases/reports'`. Only deploy-apply gets `roles/iam.serviceAccountUser` on that account. Only reports-run gets `roles/secretmanager.secretAccessor` on each of the three secret containers. The deployment identities need metadata, never secret contents.

The deployment passes the owner list through `TF_VAR_reports_owners` to `REPORTS_OWNERS`. Leave it empty before provisioning. Once provisioned, supply a valid list even while both switches are off. Each admitted owner's selected repositories can publish from a signed `workflow_run` in `.github/workflows/stoop-report.yml` on the default branch. Each repository chooses `publish: public` or `publish: private`. Public history requires a public repository. Private history requires GitHub sign-in and current Actions access on every request.

To admit individual private repositories without admitting their whole owner, use the optional masked Actions secret `METRICS_REPORTS_REPOSITORIES`. It supplements the required owner list. An owner can appear in only one list. Use up to 100 comma-separated `OWNER_ID/REPOSITORY_ID` pairs (`repository_owner_id` and `repository_id`), with no spaces or empty entries. Each ID has 1 to 16 decimal digits and no leading zero. Repository IDs must be distinct.

Each update replaces the entire secret. Use the complete reviewed list from your private record. Pipe it to `gh secret set METRICS_REPORTS_REPOSITORIES --repo jwaldrip/stoop` on standard input, keeping the list out of arguments, Git, shell history and logs. Deploy through CI. Preview and apply clear both lists when unprovisioned. When provisioned, Terraform passes `TF_VAR_reports_repositories` to `REPORTS_REPOSITORIES` only if the list has entries.

A pair requires the same App installation and default-branch reporter. The repository must be private and use `publish: private`. Both publication and reads check the owner, repository, visibility and mode. A transfer or a change to public or internal visibility invalidates the pair. Readers still need GitHub sign-in and current Actions access on every request.

A repeat upload replaces that run attempt. An identity, installation, visibility or mode change starts a separate history on publication. Withdrawal invalidates the current history and removes its name lookup. Inaccessible records can remain at rest until Firestore TTL deletes them. Reads enforce the 90-day limit independently.

To stop new uploads, remove `publish` from the reporter. To withdraw access, uninstall the App. To exclude one paired repository, remove its pair. To exclude an owner, remove its ID from the owner list or all its pairs from the repository list. Delete the optional secret when its last pair is removed. Deploy through CI with a valid remaining owner list. To contain a service-wide issue or stop the last listed owner, disable both acceptance switches while keeping the service provisioned. Removing provisioning would request deletion.

### Who may publish reports

`reports_admission = "open"` (`REPORTS_ADMISSION`), the default, lets any project whose identity verifies publish and be read: any GitHub repository with the reports App installed and a reporter workflow, and any job of an enabled provider. `allowlist` limits reports to the listed owners, repositories and projects. Reports already stored for the others stop being served and expire.

Listed publishers have no daily ceiling. Each unlisted project may publish 1,000 reports and 32 MiB per UTC date, and all unlisted projects together 10,000 reports and 256 MiB; past either, publishing gets 429 `{"refusal":"quota"}`. The counts are in the `usage` collection of the `reports` database, one document per project and date. With 90-day retention the shared ceiling bounds what unlisted projects can hold to about 23 GiB before indexes. A publish is charged before the service asks a provider anything, so one that fails a later check still counts.

The instance also holds these shared limits, each past which the answer is 429. Listed projects are outside all but the last.

| Limit, per minute unless stated | Value |
|---|---|
| Publishes of one unlisted project, and of all together | 60, 600 |
| Views of all unlisted reports together | 120 |
| Reads of unlisted job history from the store | 20, with summaries cached for one minute |
| Signed-out lookups of a report that no `reports_projects` entry names, listed GitHub and GitLab reports included | 600 |

All ceilings and limits are in `collector/internal/hosted/admission.go`. They live in one instance's memory, apart from the daily counts.

`passes_deny` also refuses reports (`REPORTS_DENY`): a denied GitHub repository ID or project key can neither publish nor be read. Public totals count every report, listed or not. Listed repositories' credit is read from their histories. Everything else is tallied as it arrives, in `tallies` (kept), `counted` and `seen` (expiring), and the first totals read counts what was stored before (`tally_meta/backfill`). A publisher's numbers are its own word, so anyone can inflate the public figure; `passes_deny` stops further reports but does not take back what was counted.

### Reports for GitLab, CircleCI, Buildkite and Bitbucket

Jobs on these providers post cumulative reports to `https://reports.stoop.build/v1/jobs`, with an identity token whose audience is that URL. The endpoint accepts `collector/schema/report-job-v1.json` (totals, 16 KiB) and `report-job-v2.json` (paired timings and optional command detail, price and provider snapshot, 64 KiB). No pass key is involved. GitHub repositories keep using the reporter workflow and are refused at this route.

`/data.json` keeps `stoop.project.history/1` for older clients. `/data.json?view=report` serves `stoop.project.history/2` with summary and paged rows. Append `/-/runs/<run key>` to the project URL for an individual run, or `/-/runs/<run key>/data.json` for `stoop.project.run/1`. The key is the provider's ID, including UUIDs. The same access checks apply to every route. Search text stays in the `X-Stoop-Search` request header.

Public GitLab.com views make one anonymous GraphQL request for live project identity, visibility and optional pipeline data. A run can include up to 100 current and 100 retried jobs, with larger lists marked partial. Stoop checks the signed project ID on every request. An unavailable visibility check never grants access.

Other GitLab and Bitbucket views can request pipeline status and up to three pages of jobs or steps separately. These extra reads share a two-second deadline. Public reports use anonymous requests. The limit for optional pipeline data is 60 views per project per minute. Bitbucket needs the `pipeline` read scope for this extra data, not for ordinary repository access. A refusal of optional data leaves the measurements available. CircleCI and Buildkite readers sign in at the source, so only the CI job can supply a snapshot. See [provider history](https://stoop.build/docs/ci.html#provider-history) for the optional settings.

Each provider is off until its variable is set. GitLab.com, CircleCI, Buildkite and Bitbucket are on; `reports_projects` lists the proof projects, which are outside the open ceilings. Both acceptance switches apply to these routes too. Change the defaults in `collector/terraform/runtime/variables.tf` in a reviewed pull request.

| Variable | Value | Project key, as listed or denied |
|---|---|---|
| `reports_gitlab` | `{ "gitlab.com" = "<OAuth application ID>" }`, one entry per instance | `gitlab:<host>:<project ID>` |
| `reports_circleci` | `true` | `circleci:<organization ID>:<project ID>:<source>`, such as `...:github.com~owner~repo` |
| `reports_buildkite` | `true` | `buildkite:<organization ID>:<pipeline ID>` |

For each GitLab instance, register an OAuth application with redirect URI `https://reports.stoop.build/auth/gitlab/callback` for gitlab.com, or `https://reports.stoop.build/auth/gitlab/callback/<instance host>` for any other instance, scope `read_api`, and **Confidential** unchecked. The separate paths keep one instance from obtaining another's sign-in code. Sign-in uses the authorization code flow with PKCE, so the service holds no GitLab secret. The application ID is public. The service must reach the instance over public HTTPS.

CircleCI and Buildkite have no sign-in of their own here. Readers sign in to the host of the source repository, either GitHub or a listed GitLab instance. A GitHub source also needs the reports GitHub App installed on that repository, which pins its ID when the first private report arrives. A GitLab source is pinned by the first authorized read, and never to a project created after the first report was stored. CircleCI names the source in its token and in its project key, so a forked build is a different project with its own report. Buildkite does not name it, so the job names it, and passes and reports hold the pipeline to the first value.

No project may have a path segment named `data.json`, which the report pages use for their data.

Who can read a report:

- A report is private unless the job asks for `mode: public`.
- A GitLab project that publishes `mode: public` while its token says the project is public is readable by anyone. Every view asks GitLab again, and a project that is no longer public has its report withdrawn.
- A CircleCI or Buildkite project may publish `mode: public` when its source passes the same public proof as key release, including the signed commit on Buildkite; otherwise it gets 403 `visibility`. It needs no GitHub App installation. Every view asks the source host again, and a source that is no longer public has its report withdrawn.
- Every other report is private. Each request asks the source host whether the reader can still list the project's pipelines (GitLab) or read the repository (a CircleCI or Buildkite source), so removing access applies to the next request. A reader without access gets the same answer as for a project that does not exist, and the reader's token is checked before anything stored is consulted. A GitLab path belongs to the project whose job token was signed latest, so an older token cannot take it back.

Buildkite refuses builds whose branch holds a colon, which is how it names fork branches. Keep that prefix setting on for pipelines that build forks. A report a Buildkite job publishes names its source repository on the job's word, so it shows what that pipeline sent, not something the source repository vouched for.

Rows are kept for 90 days. A project's source cannot change once set, except that a renamed GitLab project follows its signed path. A moved CircleCI repository has a new project key. To reset a Buildkite project after a repository move, delete the Firestore document `repos/p-<SHA-256 of the project key>` in the `reports` database. To withdraw a project, add its key to `passes_deny` (which also refuses its passes) and deploy.

### Stoop-issued identities and the signing key

Project tokens and `stoop login` need `reports_issuer` true and `passes_ci_issuers` naming `stoop`, both set by default. Turning the issuer on mounts version 1 of the secret `stoop-reports-signing-key`, a PEM RSA private key of at least 2048 bits, which the reports runtime account must be able to read. The reports service publishes the public half at `https://reports.stoop.build/.well-known/jwks.json`; its `kid` names the key.

The pass service caches that key set for five minutes. To refuse a key that leaked, whatever the cache or the published set says, add its `kid` to `passes_ci_issuers` as `stoop = { denied_keys = ["<kid>"] }` and deploy. Refusal starts when the new pass service revision takes traffic, and every Stoop-issued identity is refused until a new key is in use. Then add a new secret version and move the pinned version, in `collector/terraform/reports/main.tf` and `collector/terraform/check-plan.py`, in the same pull request or the next. Leave the old `kid` denied.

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

`claim_route_accepted` controls authenticated badge lookup. `auth_routes_accepted` controls deletion and stays locked off. A disabled route returns an empty `no-store` 410 before authentication or storage. Keep all switches off for a first deployment or replacement. Independent review is required before public activation. STOOP-DELETE-01 and STOOP-LIMIT-01 still apply before enabling deletion.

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

The existing service accepts CI reports, public totals and badge reads, and authenticated badge lookup. Developer reporting, deletion and hosted pass storage stay off. Reports expire after 35 days. Public totals and project badges include accepted CI jobs from their first UTC day. The v2 fold builds its historical aggregates from retained days. The legacy fold remains intact. Unknown badge IDs and IDs without data share the same empty response ([issue 194](https://github.com/jwaldrip/stoop/issues/194)). Recheck the log destinations above before exposing badge URLs. Anyone who has one can read that project's 30-day aggregate.

The collector accepts authenticated reports and claims from any GitHub repository unless its repository or owner ID is denied. Set the protected deployment secret `METRICS_REPORT_DENIED` to `none` or a comma-separated list of up to 200 unique entries such as `repo:123,owner:456`. IDs are positive digits without leading zeroes. An empty secret also means `none`. The new revision refuses reports and claims for denied entries. Denying a repository also makes its badge empty; denying an owner stops reports and claims from its repositories. Denial does not erase historical contributions to site totals or recall a cached badge. Keep the old `METRICS_REPORT_EXTRA_ADMISSIONS` secret unchanged until rollout is complete so a revert restores the previous list.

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

Record the run, merge OID, serving revision, image digest and traffic split. Confirm the digest matches the successful deploy's image output and 100% of traffic serves the revision. The runtime check covers the direct, Hosting and public origins. It uses a fresh Firebase Hosting `__session` cache key without logging it. The canonical URL can still serve an older response until its cache entry expires. Track that expiry separately.

Check `no-store` and advancing timestamps on totals. Use the authenticated GitHub claim to verify a real project's SVG. The SVG has no timestamp or detailed counters. Both claimed and unknown handles must return an empty 410 for JSON and the same data-free entry page for HTML. Deletion must still return 410.

If the first public proof already failed, treat the deployed revision as unverified. Revert to a known-good revision through the reviewed CI path before investigating. On the first deployment there may be no previous collector revision: reverting the workflow's activation guard alone does not withdraw the deployed service. Keep all switches off and arrange a reviewed CI change that contains public serving before retrying; the current rail has no automatic first-deployment withdrawal. Read the failed run and serving revision without modifying them:

```bash
gh run view "$run_id" --repo "$repo" --json headSha,conclusion,jobs,url
gcloud run services describe stoop-metrics --project="$project" --region=us-central1 --format=json > "$tmp/serving.json"
jq '{metadata: {name: .metadata.name, labels: .metadata.labels}, status: .status}' "$tmp/serving.json"
```

After containment and DNS readiness, restore through a reviewed main-branch change and observe its new run. If the same commit still serves and the owner has contained the failure without changing it, use the Actions UI to re-run the failed dispatcher jobs, then read the same run with `gh run watch "$run_id" --repo "$repo" --exit-status`. A new serving commit needs its own main-branch run and proof; rerunning proof for an older commit does not verify it.

### 8. Start or stop CI reporting

This repository reports by default from the Linux lint and collector test jobs on `main` pushes and same-repository pull requests. Fork and Dependabot pull requests run the same checks without reporting permission. A job sets `STOOP_REPORT=end`, runs the checks, then calls `stoop report`. `STOOP_REPORT=off` or `DO_NOT_TRACK=1` suppresses the job report. The report step cannot turn a failed check green. To opt out across the repository:

```bash
gh variable set METRICS_CI_REPORT --repo jwaldrip/stoop --body off
gh variable get METRICS_CI_REPORT --repo jwaldrip/stoop
```

Delete the variable to resume reporting for this repository. The hosted collector accepts valid GitHub Actions OIDC tokens for the report audience `https://metrics.stoop.build/v1/reports` from any repository not on the deny list. Direct reports use the submitting job's check-run ID. The reusable deploy check on `main` sends invalid report bodies and never creates a test report.

A repository can use `.github/workflows/stoop-report.yml` on its default branch, triggered by `workflow_run`, to submit counts from jobs without token permission. The reporter checks the source run, attempt and repository in GitHub, validates each source job's native counters and supplies that job's numeric check-run ID in `X-Stoop-Source-Check-Run-Id`. The collector requires the reporter's workflow reference to match that file and the token's branch ref; its job workflow reference must be empty or match. It relies on the reporter for the association with the source job and on the client for the measurements. Both direct and delegated paths key one job document by the hash of repository ID and source check-run ID, so retries do not add jobs.

For a badge, an eligible job sends `POST /v1/claim` with a separate token for `https://metrics.stoop.build`. The returned `badge` identifies an unlisted `/b/<badge>.svg` image. Anyone with that link can read net time saved. Keep the handle out of public logs. Never put a bearer token in a badge URL. Report data belongs on the reports host, where private repository access is checked separately.

For an authorized history page, Reports calls `POST /v1/repository-badge` with the verified numeric repository ID and a Google ID token for that exact Metrics URL. Only the Reports runtime identity can read this projection. It uses the same cached aggregate as the SVG. A 204 means no reported jobs. An older Metrics revision can return 404 during rollout. On failure, Reports distinguishes a past CI reading from a current one. Check the reading time when comparing with an image cached by GitHub.

The Reports homepage reads public `/v1/totals` without credentials. If that read fails, the repository form stays available. A successful homepage request alone does not establish that aggregate or private badge reads work.

Verify the next real report in the job log, then look up its `jobs` document in the project's `(default)` Firestore database. Check `accepted_ci` in the service's aggregate counters and compare `/v1/totals` and the project's badge with the site. Accepted CI jobs count from the first UTC day. A 204 alone cannot distinguish a new report from a duplicate. Never send a fabricated report to test production.

## Spending and containment

The owner is responsible for configuring and handling the $25 alert. It is an alert, not a hard spending cap. Cloud Run is public at its `run.app` address because Firebase Hosting rewrites require ingress `ALL`. Scheduled requests continue unless the owner changes the schedule through the approved deployment path.

Stoop imposes no daily job count, new-project quota or submission rate on authenticated metrics or report publishers. Repeated submissions still use the original job identity. Watch accepted jobs, reporting coverage, Firestore operations and storage charges. The anonymous read, authentication and deletion guards remain in effect, as do provider quotas and Cloud Run capacity. Use the deny list or route switches below for containment.

`reports_accepted`, `reads_accepted`, `badge_reads_accepted` and `claim_route_accepted` default on. `developer_reports_accepted` and `auth_routes_accepted` stay locked off. Each switch controls only its own route or report class. A disabled read returns an empty `no-store` 410 before a Firestore read. Successful totals and badge responses also return `no-store`. Badge results are cached per handle for 60 seconds; after a count error, retry backoff limits repeated failing reads.

The site loads fresh metrics on entry, refreshes 15 seconds after each response while visible, and refreshes when visibility returns. Live counts increase Firestore read volume compared with cached responses. Per-kind concurrency and request deadlines bound active work, but request volume and associated costs still require monitoring.

Firebase Hosting or another proxy may continue serving responses cached before this cutover even after a read switch changes. A fresh Hosting `__session` cache key bypasses the old entry for verification; check the canonical URL separately until older entries expire. Scheduler requests to `/v1/totals` can receive 410 while reads are disabled. If reads remain disabled beyond the 35-day job retention period, the aggregate can retain unverified days in `since_launch` when the expired jobs can no longer be reconciled.

To contain a particular source, add its `repo:<id>` or `owner:<id>` to `METRICS_REPORT_DENIED` through the protected deployment configuration and deploy. Verify the new revision's configuration and observe refusals of that source's legitimate reports or claims when available. To stop all intake, set `reports_accepted` to false through the protected production workflow and opt CI out as above. To stop public reads and badge lookup too, turn off their three switches. Verify 100% traffic on the new revision and a 410 on each disabled, uncached route at all three origins. Allow in-flight requests to drain. A `rollback-<digest>` tag retains an image but does not move traffic. Disabling routes does not remove prior data, provider logs or public ingress.

The request-log exclusion applies only to the project's `_Default` sink. It does not apply to other project sinks, folder or organization sinks, or other logging charges. Check those sinks separately.

### Open admission cost

Open use is approved up to $200 a month. Figures use us-central1 list prices: [Cloud Storage](https://cloud.google.com/storage/pricing) Standard $0.020 per GiB-month, $0.005 per 1,000 writes, $0.0004 per 1,000 reads and $0.12 per GiB of internet egress; [Cloud Run](https://cloud.google.com/run/pricing) $0.000024 per vCPU-second, $0.0000025 per GiB-second and $0.40 per million requests; [Firestore](https://cloud.google.com/firestore/pricing) $0.03 per 100,000 reads, $0.09 per 100,000 writes and $0.18 per GiB stored. A work unit is priced at one read, $0.0000003: a write is 3 units and 1 more per KiB committed, an object read 2, an object change 17, and each request 6. With the default ceilings, a 5 GiB daily upload ceiling and one instance, a month flat out costs at most about:

| Charge | Bound | Month |
|---|---|---|
| Cloud Run compute | one instance, always busy | $65 |
| Cloud Run requests, Firestore and object operations | 9,000,000 units a day, a tenth more with contradictions | $90 |
| Downloads | 2 GiB a day | $7 |
| Stored objects | 5 GiB a day, each kept at most nine days | $2 |
| Stored documents | what those writes can leave behind until they expire | $35 |

These are estimates from list prices, not a measured bill. The ceilings do not bound:

- A signed URL fetched more than once. A read is charged once, and its URL works for 60 seconds. A replayed upload fails its precondition but is still a billed operation.
- Requests the service refuses, including those without a valid token: $0.40 per million, beyond the instance time counted above.
- Listed tenants and tenants with a plan, which are outside the shared ceilings.

Neither Cloud Run nor a budget alert stops spending, so a hard cap needs a billing action, such as turning `passes_enabled` off, when an alert fires. The repository has no budget resource. Create the alert once, as a principal with `roles/billing.costsManager` on the billing account:

```sh
gcloud billing budgets create --billing-account=BILLING_ACCOUNT_ID --display-name="stoop passes" --budget-amount=200USD --filter-projects=projects/PROJECT_NUMBER --threshold-rule=percent=0.5 --threshold-rule=percent=0.8 --threshold-rule=percent=1.0
```

Billing data reaches a budget hours after the use.

## Registry retention and rollback

Images are pushed by digest. The registry cleanup policy retains the ten most recent versions and deletes untagged versions older than seven days, subject to the registry's cleanup schedule, and keeps every tag with the `serving`, `rollback` or `candidate` prefix. The deploy identity holds `roles/artifactregistry.writer`, which can create and update tags but not delete them, and `gcloud artifacts docker tags add` deletes an existing tag before recreating it. Retention tags are therefore created once and never moved: each is named for its digest, `serving-<hex>`, `rollback-<hex>` or `candidate-<hex>`, where `<hex>` is the 64 hex digits after `sha256:`. Before pushing, the workflow tags the live digest `serving-<hex>` and `rollback-<hex>`. It tags the new digest `candidate-<hex>` before deployment and `serving-<hex>` after confirming the new digest is live. `protect-image.sh` fails closed on an unreadable listing, a duplicate tag, a tag that points at a different image, or a readback that differs from the digest. Which image serves is decided by Cloud Run traffic, never by a tag: an older image keeps its `serving-` tag after it stops serving. Tagged images are kept indefinitely, so the registry grows by one image per deploy; a cleanup policy that expires old tagged versions is a separate Terraform change. The mutable tags of the first failed deploy (`candidate`, pointing at an older image) are never read or moved and stay until removed by an administrator. Other tagged artifacts remain retained because the delete policy covers untagged images only. An interrupted run can leave an untagged unused build for cleanup. Check the deployed digest and protection tags during the first authorized rollout.

## PKEY rotation and deletion

**Do not revoke, disable, replace or destroy version 1 as a routine rotation.** Project keys are derived using the current PKEY, and `/v1/delete` currently derives only the current key. Switching keys without compatibility support would leave earlier rows outside a caller's deletion path.

Before rotation, merge and deploy a reviewed change that accepts a legacy key and makes deletion cover project keys derived from both the current and legacy secrets. It must preserve deletion for all previously written rows, including across retries. Then create a new secret version as a new resource, keep version 1 available as the legacy key, and mount the new version as current. Verify both old-key and new-key deletions in a safe test environment before changing production traffic. The owner must verify that no rows written under the old key remain before unmounting and disabling version 1. CI has no secret-version destruction permission.

The alternative is an explicit owner-approved purge of the affected `jobs` and `projects` records before revocation. A purge is destructive and must be separately authorized. Merely waiting for TTL, changing the current key, or receiving a successful delete for the new key is not proof that the old-key rows are gone.

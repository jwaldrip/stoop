# stoop.build DNS

The `stoop-build` zone remains in `waldrip-net`; its existing delegation and provider-managed NS and SOA records stay in place. The first plan must show four imports with no changes to those resources and one creation, `metrics.stoop.build` CNAME. The live zone has an empty description, which the provider rejects as input, so Terraform ignores that field. Cloud DNS omits `dnssec_config` for the unsigned zone; explicitly setting `off` caused a planned update, so the configuration leaves the existing implicit default untouched.

The Firebase readback at 2026-12-10 03:52:16 UTC listed only the CNAME in `requiredDnsUpdates`; [Firebase's custom-domain API](https://firebase.google.com/docs/reference/hosting/rest/v1beta1/projects.sites.customDomains#OwnershipState) identifies a CNAME to the site's default domain as an ownership method, and its certificate verification challenges support advance setup. If ownership, hosting, or the certificate is not active after the CNAME resolves, read `requiredDnsUpdates` again and propose exactly the records it then requires in a follow-up pull request.

## Owner setup

After review and before merging, an owner with IAM, zone-policy and state-bucket administration rights runs the following from the reviewed branch. It creates two service accounts, two WIF pools, two custom roles, grants the specific zone and bucket permissions, and sets `DNS_GCP_PROJECT_NUMBER` in GitHub. It stops if the bucket lacks uniform access or the zone IAM policy is no longer empty. The script is one-time: if it stops partway through, inspect the completed steps before running any more commands.

```bash
bash deploy/terraform/owner-bootstrap.sh
```

In repository Settings, Environments, create `stoop-dns-production`: require Jason (`jwaldrip`, user ID `43164`) as the sole reviewer, allow self-review, disable administrator bypass, and restrict deployment branches to `main` through a custom branch policy. The workflow checks those settings before and after the approval. Inspect the main-run preview, verify the expected four imports and one creation, and approve that environment job. The apply regenerates and guards the plan and requires its resource-change fingerprint to match the reviewed preview.

| Identity | Grant | Scope |
|---|---|---|
| `stoop-dns-plan` | `roles/dns.reader` | `stoop-build` managed zone |
| `stoop-dns-apply` | `roles/dns.reader`, custom `stoopDnsRecordWriter` | `stoop-build` managed zone; writer excludes zone deletion and IAM administration |
| `stoop-dns-plan` | `roles/storage.objectViewer` with object-name condition | Objects under `stoop/` in `waldrip-net-terraform-state` |
| `stoop-dns-apply` | `roles/storage.objectAdmin` with object-name condition | Objects and locks under `stoop/` |
| `stoop-dns-apply` | custom `stoopDnsStateList`: `storage.buckets.get`, `storage.objects.list` | State bucket; object names across the bucket can be listed, but object content access remains limited to `stoop/` |

Terraform's GCS backend lists workspaces and Cloud Storage evaluates `storage.objects.list` at bucket scope, so its listing permission cannot be constrained with an object-name condition. The plan identity reads the one state object directly into a private local backend and has no state-write or bucket-list grant. [Cloud Storage IAM conditions](https://cloud.google.com/storage/docs/access-control/iam#conditions) document that limitation.

The apply WIF provider pins the repository name and immutable IDs, `refs/heads/main`, the DNS workflow, the `push` event, and the protected environment. The separate preview provider permits only the same main-hosted workflow on `push` or `pull_request_target`; the latter job checks the immutable source-repository ID before obtaining an identity. Fork PRs get static checks but no cloud identity. The authenticated PR preview becomes available once the workflow is on `main`, because `pull_request_target` uses the base-branch workflow.

## First apply proof

Query the authoritative zone and Firebase after CI applies; compare apex A and AAAA and `www` against their imported values, and check the metrics CNAME. Firebase's custom domain was last updated at `2026-12-05T02:00:45Z`; Firebase says it deletes a custom domain that has been outside `OWNERSHIP_ACTIVE` for more than 30 days without an update.

```bash
gcloud dns record-sets list --zone=stoop-build --project=waldrip-net --account=jason@waldrip.net

token=$(gcloud auth print-access-token --account=jason@waldrip.net)
curl --fail --silent --show-error \
  --config <(printf 'header = "Authorization: Bearer %s"\n' "$token") \
  --header 'X-Goog-User-Project: stoop-metrics' \
  'https://firebasehosting.googleapis.com/v1beta1/projects/stoop-metrics/sites/stoop-metrics-metrics/customDomains/metrics.stoop.build' \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps({"hostState":d.get("hostState"),"ownershipState":d.get("ownershipState"),"certState":(d.get("cert") or {}).get("state"),"requiredDnsUpdates":d.get("requiredDnsUpdates"),"issues":d.get("issues")}, indent=2))'
unset token
```

Acceptance is `HOST_ACTIVE`, `OWNERSHIP_ACTIVE`, and `CERT_ACTIVE`, with the expected DNS records. An intermediate `OWNERSHIP_PENDING` is not acceptance. If a plan, guard, approval gate, or Firebase readback fails, leave the result unverified and investigate; do not apply from a workstation.

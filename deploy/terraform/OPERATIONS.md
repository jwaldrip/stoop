# stoop.build DNS

The `stoop-build` zone remains in `waldrip-net`; its delegation and provider-managed NS and SOA records stay in place. The first plan must show four imports with no changes and one creation, the `metrics.stoop.build` CNAME. The zone has an empty description, which the provider rejects as input, so Terraform ignores that field. Cloud DNS omits `dnssec_config` for the unsigned zone; explicitly setting `off` caused an update in the import plan, so the configuration preserves the implicit default.

The Firebase readback at 2026-12-10 03:52:16 UTC listed only the CNAME in `requiredDnsUpdates`; [Firebase's custom-domain API](https://firebase.google.com/docs/reference/hosting/rest/v1beta1/projects.sites.customDomains#OwnershipState) identifies a CNAME to the site's default domain as an ownership method. If ownership, hosting, or the certificate is not active after the CNAME resolves, read `requiredDnsUpdates` again and propose exactly the records it then requires in a follow-up pull request.

## Owner setup

After review and before merging, an owner with IAM, zone-policy, and bucket administration rights runs this from the reviewed branch:

```bash
bash deploy/terraform/owner-bootstrap.sh
```

The script creates the dedicated `stoop-build-dns-tfstate` bucket in `waldrip-net` with uniform access, public access prevention, object versioning and the purpose label `purpose=stoop-dns-tfstate`; two service accounts and WIF pools; the DNS record-writer role; the scoped grants; and the GitHub project-number variable. The shared `waldrip-net-terraform-state` bucket is untouched. The script can be rerun after interruption: it checks existing objects, adds only missing bindings, preserves the zone policy with an etag, retries one stale-etag conflict, and prints a final readback. Existing objects with conflicting security settings cause it to stop. A reused bucket is adopted only when it carries the purpose label, or when it is empty and unlabelled (an interrupted create), and every object in it must sit under `dns/`. The script also refuses a conditional binding it would otherwise broaden, and any binding on a dedicated service account other than its own unconditional workload identity binding.

In repository Settings, Environments, create `stoop-dns-production`: require Jason (`jwaldrip`, user ID `43164`) as sole reviewer, allow self-review, disable administrator bypass, and restrict deployment branches to `main` through a custom branch policy. The workflow checks those settings before authentication and again after approval. Inspect the main-run preview, verify four unchanged imports and one CNAME creation, and approve the environment job. Apply regenerates and guards the plan, compares its fingerprint to the preview, checks for a metrics record collision and a superseded DNS tree, then applies the saved plan.

| Identity | Grant | Scope |
|---|---|---|
| `stoop-dns-plan` | `roles/dns.reader` | `stoop-build` zone |
| `stoop-dns-apply` | `roles/dns.reader`, custom `stoopDnsRecordWriter` | `stoop-build` zone; the custom role excludes zone deletion and IAM administration |
| `stoop-dns-plan` | `roles/storage.objectViewer` | Dedicated `stoop-build-dns-tfstate` bucket |
| `stoop-dns-apply` | `roles/storage.objectAdmin` | Dedicated `stoop-build-dns-tfstate` bucket, including Terraform state locks |

Both WIF providers pin the repository name and immutable IDs, `refs/heads/main`, the DNS workflow, and the `push` event; apply also requires the protected environment. Pull requests, including same-repository PRs, run static checks without a cloud identity. There is no live plan before merge; a wrong plan is rejected by the main preview or left unapproved.

## First apply proof

Read the control-plane records, query each authoritative nameserver, and make a TLS-verified request. Firebase's custom domain was last updated at `2026-12-05T02:00:45Z`; Firebase says it deletes a custom domain that has been outside `OWNERSHIP_ACTIVE` for more than 30 days without an update.

```bash
gcloud dns record-sets list --zone=stoop-build --project=waldrip-net --account=jason@waldrip.net
for ns in ns-cloud-b1.googledomains.com ns-cloud-b2.googledomains.com ns-cloud-b3.googledomains.com ns-cloud-b4.googledomains.com; do
  dig +norecurse +noall +answer "@$ns" stoop.build. A
  dig +norecurse +noall +answer "@$ns" stoop.build. AAAA
  dig +norecurse +noall +answer "@$ns" www.stoop.build. CNAME
  dig +norecurse +noall +answer "@$ns" metrics.stoop.build. CNAME
done
curl --silent --show-error --output /dev/null --write-out 'HTTP %{http_code}; TLS verification %{ssl_verify_result}\n' https://metrics.stoop.build/

token=$(gcloud auth print-access-token --account=jason@waldrip.net)
curl --fail --silent --show-error \
  --config <(printf 'header = "Authorization: Bearer %s"\n' "$token") \
  --header 'X-Goog-User-Project: stoop-metrics' \
  'https://firebasehosting.googleapis.com/v1beta1/projects/stoop-metrics/sites/stoop-metrics-metrics/customDomains/metrics.stoop.build' \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps({"hostState":d.get("hostState"),"ownershipState":d.get("ownershipState"),"certState":(d.get("cert") or {}).get("state"),"requiredDnsUpdates":d.get("requiredDnsUpdates"),"issues":d.get("issues")}, indent=2))'
unset token
```

Acceptance requires the expected A, AAAA and CNAME records from every authoritative server, a successful TLS-verified request, and Firebase states `HOST_ACTIVE`, `OWNERSHIP_ACTIVE`, and `CERT_ACTIVE`. An intermediate `OWNERSHIP_PENDING` is not acceptance. If a guard, approval gate, or readback fails, leave the result unverified and investigate; do not apply from a workstation.

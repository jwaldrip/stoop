#!/usr/bin/env bash
# Fail unless the Firebase Hosting custom domain and its certificate are active.
# This replaces the human readiness check that used to precede the production approval.
set -euo pipefail
set +x
if [[ $# -lt 1 || $# -gt 2 || ! "$1" =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ || ! "${2:-metrics}" =~ ^(metrics|reports)$ ]]; then
  echo 'usage: check-domain-ready.sh PROJECT_ID [metrics|reports]' >&2
  exit 2
fi
project=$1
site=${2:-metrics}
domain="$site.stoop.build"
umask 077
tmp="$(mktemp -d "${TMPDIR:-/tmp}/stoop-domain.XXXXXXXX")"
trap 'rm -rf -- "$tmp"' EXIT
stop() {
  echo "STOP: $1 Do not deploy the runtime until $domain is ready." >&2
  exit 1
}
token="$(gcloud auth print-access-token)" || stop 'Cannot mint a read token.'
[[ -n "$token" ]] || stop 'Cannot mint a read token.'
url="https://firebasehosting.googleapis.com/v1beta1/projects/$project/sites/$project-$site/customDomains/$domain"
# The bearer token stays off the command line; the response body is never printed.
curl --silent --show-error --fail-with-body --config <(printf 'header = "Authorization: Bearer %s"\n' "$token") "$url" > "$tmp/domain.json" || {
  unset token
  stop 'The custom domain could not be read.'
}
unset token
if jq -e '
  type == "object" and
  .hostState == "HOST_ACTIVE" and .ownershipState == "OWNERSHIP_ACTIVE" and .cert.state == "CERT_ACTIVE" and
  ((.issues // []) | type == "array" and length == 0)
' "$tmp/domain.json" > /dev/null 2>&1; then
  echo 'DNS and certificate ready'
  exit 0
fi
states="$(jq -r '[.hostState, .ownershipState, .cert.state] | map(if type == "string" and test("^[A-Z_]+$") then . else "unknown" end) | join(" ")' "$tmp/domain.json" 2> /dev/null)" || states='unreadable'
stop "DNS or certificate is not ready or unreadable (hostState ownershipState certState: $states)."

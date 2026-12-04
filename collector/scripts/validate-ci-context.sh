#!/usr/bin/env bash
set -euo pipefail
if [[ "${GITHUB_REPOSITORY:-}" != 'jwaldrip/stoop' || "${GITHUB_REPOSITORY_ID:-}" != '1461965814' || "${GITHUB_REPOSITORY_OWNER_ID:-}" != '43164' || "${GITHUB_EVENT_NAME:-}" != 'push' || "${GITHUB_REF:-}" != 'refs/heads/main' || "${GITHUB_WORKFLOW_REF:-}" != 'jwaldrip/stoop/.github/workflows/collector.yml@refs/heads/main' ]]; then
  echo 'Unexpected caller identity.' >&2
  exit 1
fi
if [[ ! "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ ]] || [[ "$(git rev-parse --verify HEAD)" != "$GITHUB_SHA" ]]; then
  echo 'Checkout does not match the push commit.' >&2
  exit 1
fi
if [[ ! "${METRICS_GCP_PROJECT:-}" =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ ]] || [[ ! "${METRICS_GCP_PROJECT_NUMBER:-}" =~ ^[0-9]+$ ]] || [[ "${METRICS_WIF_PROVIDER:-}" != "projects/$METRICS_GCP_PROJECT_NUMBER/locations/global/workloadIdentityPools/stoop-github/providers/stoop-main" ]]; then
  echo 'Invalid project, project number or WIF provider.' >&2
  exit 1
fi
if [[ ! "${METRICS_TF_STATE_BUCKET:-}" =~ ^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$ || "$METRICS_TF_STATE_BUCKET" == *..* ]]; then
  echo 'Invalid Terraform state bucket.' >&2
  exit 1
fi

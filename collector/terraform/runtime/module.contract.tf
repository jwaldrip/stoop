module "contract" {
  source     = "../contract"
  project_id = var.project_id
}

module "hosted_reports" {
  count            = var.reports_provisioned ? 1 : 0
  source           = "../reports"
  project_id       = var.project_id
  image            = var.image
  commit_sha       = var.commit_sha
  publish_accepted = var.reports_publish_accepted
  views_accepted   = var.reports_views_accepted
  github_app_id    = var.reports_github_app_id
  github_client_id = var.reports_github_client_id
  owners           = var.reports_owners
  repositories     = var.reports_repositories
  gitlab           = var.reports_gitlab
  circleci         = var.reports_circleci
  buildkite        = var.reports_buildkite
  projects         = var.reports_projects

  providers = {
    google      = google
    google-beta = google-beta
  }
}

module "passes" {
  count          = var.passes_provisioned ? 1 : 0
  source         = "../passes"
  project_id     = var.project_id
  project_number = var.project_number
  image          = var.image
  commit_sha     = var.commit_sha
  enabled        = var.passes_enabled
  sealed         = true
  idle_days      = 5
  repositories   = var.passes_repositories

  job_audience     = var.passes_session_accepted ? "https://passes.stoop.build" : null
  admission        = var.passes_admission
  open_daily_bytes = var.passes_open_daily_bytes == 0 ? null : var.passes_open_daily_bytes
  deny             = var.passes_deny
  ci_issuers       = var.passes_ci_issuers

  open_quota_bytes         = var.passes_open_quota_bytes
  open_requests_per_second = var.passes_open_requests_per_second
  open_ceilings            = var.passes_open_ceilings
  max_instances            = var.passes_max_instances
  key_release              = var.passes_key_release
  key_release_providers    = var.passes_key_release_providers
}

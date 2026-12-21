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

  providers = {
    google      = google
    google-beta = google-beta
  }
}

module "passes" {
  count               = var.passes_provisioned ? 1 : 0
  source              = "../passes"
  project_id          = var.project_id
  project_number      = var.project_number
  image               = var.image
  commit_sha          = var.commit_sha
  enabled             = var.passes_enabled
  sealed              = true
  idle_days           = 5
  requests_per_second = 30
  repositories        = var.passes_repositories
}

terraform {
  required_providers {
    google      = { source = "hashicorp/google" }
    google-beta = { source = "hashicorp/google-beta" }
  }
}

variable "project_id" { type = string }
variable "image" { type = string }
variable "commit_sha" { type = string }
variable "publish_accepted" { type = bool }
variable "views_accepted" { type = bool }
variable "github_app_id" { type = string }
variable "github_client_id" { type = string }
variable "owners" {
  type      = string
  sensitive = true
}
variable "repositories" {
  description = "GitHub owner ID/repository ID pairs admitted for private reports."
  type        = string
  sensitive   = true
  default     = ""
}

variable "gitlab" {
  description = "GitLab instance host to public OAuth application ID. Each entry turns that instance on."
  type        = map(string)
  default     = {}
}
variable "circleci" {
  type    = bool
  default = false
}
variable "buildkite" {
  type    = bool
  default = false
}
variable "bitbucket" {
  type    = bool
  default = false
}
variable "bitbucket_client" {
  description = "Bitbucket OAuth consumer key. Empty leaves sign-in with Bitbucket off."
  type        = string
  default     = ""
}
variable "issuer" {
  description = "Issue Stoop identities for project tokens and stoop login."
  type        = bool
  default     = false
}
variable "projects" {
  description = "Tenant keys of the listed projects outside GitHub."
  type        = list(string)
  default     = []
}
variable "admission" {
  description = "allowlist, or open to admit any verified project within daily ceilings."
  type        = string
  default     = "allowlist"
}
variable "deny" {
  description = "Tenant keys and GitHub repository IDs refused even when listed."
  type        = list(string)
  default     = []
}
variable "passes_pins" {
  description = "The pass service's /v1/pins address. Buildkite reports are refused without it."
  type        = string
  default     = null
}

locals {
  # Providers left off add no environment entry.
  provider_env = merge(
    length(var.gitlab) == 0 ? {} : { REPORTS_GITLAB = jsonencode(var.gitlab) },
    var.circleci ? { REPORTS_CIRCLECI = "true" } : {},
    var.buildkite ? { REPORTS_BUILDKITE = "true" } : {},
    var.bitbucket ? { REPORTS_BITBUCKET = "true" } : {},
    var.bitbucket_client == "" ? {} : { REPORTS_BITBUCKET_CLIENT_ID = var.bitbucket_client },
    var.issuer ? { REPORTS_ISSUER = "true" } : {},
    length(var.projects) == 0 ? {} : { REPORTS_PROJECTS = join(",", var.projects) },
    var.admission == "allowlist" ? {} : { REPORTS_ADMISSION = var.admission },
    length(var.deny) == 0 ? {} : { REPORTS_DENY = join(",", var.deny) },
    var.passes_pins == null ? {} : { REPORTS_PASSES_PINS = var.passes_pins },
  )
}

resource "google_cloud_run_v2_service" "reports" {
  project              = var.project_id
  name                 = "stoop-reports"
  location             = "us-central1"
  ingress              = "INGRESS_TRAFFIC_ALL"
  invoker_iam_disabled = true
  default_uri_disabled = false
  deletion_protection  = true
  labels               = { stoop-commit = var.commit_sha }

  template {
    service_account                  = "stoop-metrics-reports-run@${var.project_id}.iam.gserviceaccount.com"
    timeout                          = "30s"
    max_instance_request_concurrency = 80
    scaling {
      min_instance_count = 0
      max_instance_count = 1
    }
    containers {
      image   = var.image
      command = ["/stoop-reports"]
      resources {
        limits   = { cpu = "1", memory = "512Mi" }
        cpu_idle = true
      }
      dynamic "env" {
        for_each = {
          GOOGLE_CLOUD_PROJECT = var.project_id
          FIRESTORE_DATABASE   = "reports"
          PUBLIC_ORIGIN        = "https://reports.stoop.build"
          PUBLISH_AUDIENCE     = "https://reports.stoop.build/v1/runs"
          PUBLISH_ACCEPTED     = tostring(var.publish_accepted)
          VIEWS_ACCEPTED       = tostring(var.views_accepted)
          GITHUB_APP_ID        = var.github_app_id
          GITHUB_CLIENT_ID     = var.github_client_id
        }
        content {
          name  = env.key
          value = env.value
        }
      }
      env {
        name  = "REPORTS_OWNERS"
        value = var.owners
      }
      dynamic "env" {
        for_each = nonsensitive(var.repositories != "") ? ["REPORTS_REPOSITORIES"] : []
        content {
          name  = env.value
          value = var.repositories
        }
      }
      dynamic "env" {
        for_each = local.provider_env
        content {
          name  = env.key
          value = env.value
        }
      }
      dynamic "env" {
        for_each = merge(
          {
            APP_KEY      = "stoop-reports-app-key"
            OAUTH_SECRET = "stoop-reports-oauth-secret"
            SESSION_KEY  = "stoop-reports-session-key"
          },
          var.bitbucket_client == "" ? {} : { REPORTS_BITBUCKET_CLIENT_SECRET = "stoop-reports-bitbucket-secret" },
          var.issuer ? { REPORTS_SIGNING_KEY = "stoop-reports-signing-key" } : {},
        )
        content {
          name = env.key
          value_source {
            secret_key_ref {
              secret  = env.value
              version = "1"
            }
          }
        }
      }
    }
  }
}

resource "google_firebase_hosting_version" "reports" {
  provider = google-beta
  site_id  = "${var.project_id}-reports"
  config {
    rewrites {
      glob = "**"
      run {
        service_id = google_cloud_run_v2_service.reports.name
        region     = google_cloud_run_v2_service.reports.location
      }
    }
  }
}

resource "google_firebase_hosting_release" "reports" {
  provider     = google-beta
  site_id      = "${var.project_id}-reports"
  version_name = google_firebase_hosting_version.reports.name
}

output "uri" { value = google_cloud_run_v2_service.reports.uri }
output "environment" { value = local.provider_env }

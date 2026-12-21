variable "project_id" { type = string }
variable "project_number" {
  type = string
  validation {
    condition     = can(regex("^[0-9]+$", var.project_number))
    error_message = "project_number must be numeric."
  }
}
variable "image" { type = string }
variable "commit_sha" { type = string }
variable "enabled" { type = bool }
variable "sealed" {
  type    = bool
  default = false
}
variable "requests_per_second" {
  description = "Optional per-repository request rate. Omit it to disable request and use rate limits."
  type        = number
  default     = null
  validation {
    condition = var.requests_per_second == null ? true : (
      var.requests_per_second >= 1 && var.requests_per_second <= 30 &&
      floor(var.requests_per_second) == var.requests_per_second
    )
    error_message = "The pass request rate must be an integer from 1 through 30 when set."
  }
}
variable "idle_days" {
  description = "Expire an unused pass this many days after publication or the last reported skip."
  type        = number
  default     = 7
  nullable    = false
  validation {
    condition     = var.idle_days >= 1 && var.idle_days <= 7 && floor(var.idle_days) == var.idle_days
    error_message = "Pass inactivity must be a whole number of days from 1 through 7."
  }
}
variable "repositories" {
  description = "Admitted repositories and their optional upload allowances in bytes. A null allowance leaves uploads uncapped."
  type = map(object({
    quota_bytes = optional(number)
  }))
  validation {
    condition     = alltrue([for id in keys(var.repositories) : can(regex("^[1-9][0-9]{0,19}$", id)) || can(regex("^gitlab:[a-z0-9.-]+(:[0-9]+)?:[1-9][0-9]{0,19}$", id)) || can(regex("^(circleci|buildkite):[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", id))])
    error_message = "Repository keys must be valid provider-scoped tenant identifiers."
  }
  validation {
    condition = alltrue([
      for repo in values(var.repositories) : repo.quota_bytes == null ? true : (
        repo.quota_bytes > 0 && repo.quota_bytes <= 9223372036854775807 &&
        floor(repo.quota_bytes) == repo.quota_bytes
      )
    ])
    error_message = "Upload allowances must be positive, integral 64-bit byte counts when set."
  }
}
variable "ci_issuers" {
  type = object({
    gitlab    = optional(object({ issuer = string }))
    circleci  = optional(object({ org_id = string }))
    buildkite = optional(object({}))
  })
  default = {}
}

locals {
  service_account = "stoop-metrics-passes-run@${var.project_id}.iam.gserviceaccount.com"
  origin          = "https://stoop-passes-${var.project_number}.us-central1.run.app"
  ci_issuers      = { for name, provider in var.ci_issuers : name => provider if provider != null }
}

resource "google_cloud_run_v2_service" "passes" {
  project              = var.project_id
  name                 = "stoop-passes"
  location             = "us-central1"
  ingress              = "INGRESS_TRAFFIC_ALL"
  invoker_iam_disabled = true
  default_uri_disabled = false
  deletion_protection  = false
  labels = {
    stoop-commit = var.commit_sha
  }

  template {
    service_account                  = local.service_account
    timeout                          = "60s"
    max_instance_request_concurrency = 10
    scaling {
      min_instance_count = 0
      max_instance_count = 1
    }
    containers {
      image   = var.image
      command = ["/stoop-passes"]
      resources {
        limits = {
          cpu    = "1"
          memory = "512Mi"
        }
        cpu_idle = true
      }
      env {
        name  = "GOOGLE_CLOUD_PROJECT"
        value = var.project_id
      }
      env {
        name  = "FIRESTORE_DATABASE"
        value = "(default)"
      }
      env {
        name  = "PASSES_BUCKET"
        value = "${var.project_id}-passes"
      }
      env {
        name  = "PASSES_ORIGIN"
        value = local.origin
      }
      env {
        name  = "PASSES_ACCOUNT"
        value = local.service_account
      }
      env {
        name  = "PASSES_REPOSITORIES"
        value = jsonencode({ for id, repo in var.repositories : id => repo.quota_bytes })
      }
      dynamic "env" {
        for_each = var.requests_per_second == null ? [] : [var.requests_per_second]
        content {
          name  = "PASSES_REQUESTS_PER_SECOND"
          value = tostring(env.value)
        }
      }
      env {
        name  = "PASSES_IDLE_DAYS"
        value = tostring(var.idle_days)
      }
      # Preserve the GitHub-only deployment's existing environment.
      dynamic "env" {
        for_each = length(local.ci_issuers) == 0 ? [] : [jsonencode(local.ci_issuers)]
        content {
          name  = "PASSES_PROVIDERS"
          value = env.value
        }
      }
      env {
        name  = "PASSES_ENABLED"
        value = tostring(var.enabled)
      }
      env {
        name  = "PASSES_SEALED"
        value = tostring(var.sealed)
      }
    }
  }
}

output "uri" { value = google_cloud_run_v2_service.passes.uri }
output "origin" { value = local.origin }
output "requests_per_second_env" {
  value = one([for env in one(one(google_cloud_run_v2_service.passes.template).containers).env : env.value if env.name == "PASSES_REQUESTS_PER_SECOND"])
}
output "idle_days_env" {
  value = one([for env in one(one(google_cloud_run_v2_service.passes.template).containers).env : env.value if env.name == "PASSES_IDLE_DAYS"])
}
output "repositories_env" {
  value = one([for env in one(one(google_cloud_run_v2_service.passes.template).containers).env : env.value if env.name == "PASSES_REPOSITORIES"])
}

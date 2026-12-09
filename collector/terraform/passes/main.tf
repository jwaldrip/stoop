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
variable "repositories" {
  type = map(object({
    quota_bytes = optional(number)
  }))
}

locals {
  service_account = "stoop-metrics-passes-run@${var.project_id}.iam.gserviceaccount.com"
  origin          = "https://stoop-passes-${var.project_number}.us-central1.run.app"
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
      env {
        name  = "PASSES_ENABLED"
        value = tostring(var.enabled)
      }
    }
  }
}

output "uri" { value = google_cloud_run_v2_service.passes.uri }
output "origin" { value = local.origin }
output "repositories_env" {
  value = one([for env in one(one(google_cloud_run_v2_service.passes.template).containers).env : env.value if env.name == "PASSES_REPOSITORIES"])
}

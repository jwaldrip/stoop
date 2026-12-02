resource "google_cloud_run_v2_service" "collector" {
  project              = var.project_id
  name                 = module.contract.service_name
  location             = module.contract.region
  ingress              = "INGRESS_TRAFFIC_ALL"
  invoker_iam_disabled = true
  deletion_protection  = false
  labels = {
    stoop-commit = var.commit_sha
  }

  template {
    service_account                  = data.google_service_account.runtime.email
    timeout                          = "30s"
    max_instance_request_concurrency = 80

    scaling {
      min_instance_count = 0
      max_instance_count = 3
    }

    containers {
      image = var.image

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
        value = module.contract.database_name
      }
      env {
        name  = "REPORTS_ACCEPTED"
        value = tostring(var.reports_accepted)
      }
      env {
        name  = "DEVELOPER_REPORTS_ACCEPTED"
        value = tostring(var.developer_reports_accepted)
      }
      env {
        name  = "PUBLIC_ORIGIN"
        value = module.contract.public_origin
      }
      env {
        name  = "DELETE_AUDIENCE"
        value = module.contract.delete_audience
      }
      env {
        name = "PKEY_SECRET"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.pkey.secret_id
            version = "1"
          }
        }
      }
    }
  }

  depends_on = [
    google_firestore_field.expire_at,
    google_firestore_index.collector,
    google_firebaserules_release.firestore,
    google_logging_project_exclusion.requests,
    google_secret_manager_secret_version.pkey,
    time_sleep.secret_iam,
  ]
}

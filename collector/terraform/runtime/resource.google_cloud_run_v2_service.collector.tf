resource "google_cloud_run_v2_service" "collector" {
  project              = var.project_id
  name                 = module.contract.service_name
  location             = module.contract.region
  ingress              = "INGRESS_TRAFFIC_ALL"
  invoker_iam_disabled = true
  default_uri_disabled = false
  deletion_protection  = false
  labels = {
    stoop-commit = var.commit_sha
  }

  template {
    service_account                  = module.contract.runtime_account_email
    timeout                          = "30s"
    max_instance_request_concurrency = 80

    scaling {
      min_instance_count = 0
      max_instance_count = 2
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
        name  = "READS_ACCEPTED"
        value = tostring(var.reads_accepted)
      }
      env {
        name  = "BADGE_READS_ACCEPTED"
        value = tostring(var.badge_reads_accepted)
      }
      env {
        name  = "AUTH_ROUTES_ACCEPTED"
        value = tostring(var.auth_routes_accepted)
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
        name  = "REPORT_AUDIENCE"
        value = module.contract.report_audience
      }
      env {
        name  = "REPORT_REPOSITORY_IDS"
        value = join(",", module.contract.report_repository_ids)
      }
      env {
        name  = "REPORT_OWNER_ID"
        value = "43164"
      }
      env {
        name  = "REPORT_CI_WORKFLOW"
        value = "jwaldrip/stoop/.github/workflows/ci.yml@refs/heads/main"
      }
      env {
        name  = "REPORT_COLLECTOR_WORKFLOW"
        value = "jwaldrip/stoop/.github/workflows/collector.yml@refs/heads/main"
      }
      env {
        name  = "REPORT_PROOF_WORKFLOW"
        value = "jwaldrip/stoop/.github/workflows/collector-deploy.yml@refs/heads/main"
      }
      env {
        name = "PKEY_SECRET"
        value_source {
          secret_key_ref {
            secret  = module.contract.secret_name
            version = "1"
          }
        }
      }
    }
  }

  lifecycle {
    precondition {
      condition = length(local.firestore_index_config.fieldOverrides) == 0 && alltrue([
        for index in local.firestore_index_config.indexes : index.queryScope == "COLLECTION"
      ])
      error_message = "The index JSON must contain only COLLECTION indexes and no field overrides."
    }
  }
  depends_on = [google_firestore_index.collector]
}

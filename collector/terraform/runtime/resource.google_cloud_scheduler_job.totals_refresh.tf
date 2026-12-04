resource "google_cloud_scheduler_job" "totals_refresh" {
  project          = var.project_id
  region           = module.contract.region
  name             = module.contract.scheduler_name
  schedule         = "*/15 * * * *"
  time_zone        = "Etc/UTC"
  attempt_deadline = "30s"

  retry_config {
    retry_count = 0
  }

  http_target {
    http_method = "GET"
    uri         = "${google_cloud_run_v2_service.collector.uri}/v1/totals"
  }
}

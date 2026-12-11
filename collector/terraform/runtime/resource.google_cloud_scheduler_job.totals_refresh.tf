resource "google_cloud_scheduler_job" "totals_refresh" {
  project          = var.project_id
  region           = module.contract.region
  name             = module.contract.scheduler_name
  schedule         = "*/15 * * * *"
  time_zone        = "Etc/UTC"
  attempt_deadline = "30s"

  # No retry_config on purpose. The API default is no retries (retryCount 0, maxRetryDuration 0s),
  # and it returns no retryConfig for that state. The provider cannot represent a declared
  # retry_count of 0: it omits the zero from the request and reads back no block, so a declared
  # block planned an update on every run and failed the post-apply clean-plan check.

  http_target {
    http_method = "GET"
    uri         = "${google_cloud_run_v2_service.collector.uri}/v1/totals"
  }
}

resource "google_firebase_hosting_version" "metrics" {
  provider = google-beta

  site_id = module.contract.hosting_site_id
  config {
    rewrites {
      glob = "**"
      run {
        service_id = google_cloud_run_v2_service.collector.name
        region     = google_cloud_run_v2_service.collector.location
      }
    }
  }
}

resource "google_firebase_hosting_release" "metrics" {
  provider = google-beta

  site_id      = module.contract.hosting_site_id
  version_name = google_firebase_hosting_version.metrics.name
}

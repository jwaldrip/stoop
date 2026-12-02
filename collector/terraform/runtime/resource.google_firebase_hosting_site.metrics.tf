resource "google_firebase_hosting_site" "metrics" {
  provider = google-beta

  project         = var.project_id
  site_id         = module.contract.hosting_site_id
  deletion_policy = "PREVENT"
}

resource "google_firebase_hosting_version" "metrics" {
  provider = google-beta

  site_id = google_firebase_hosting_site.metrics.site_id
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

  site_id      = google_firebase_hosting_site.metrics.site_id
  version_name = google_firebase_hosting_version.metrics.name
}

resource "google_firebase_hosting_custom_domain" "metrics" {
  provider = google-beta

  project               = var.project_id
  site_id               = google_firebase_hosting_site.metrics.site_id
  custom_domain         = "metrics.stoop.build"
  wait_dns_verification = false
  deletion_policy       = "PREVENT"

  depends_on = [google_firebase_hosting_release.metrics]
}

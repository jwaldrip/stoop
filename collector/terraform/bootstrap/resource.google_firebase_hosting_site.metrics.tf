resource "google_firebase_hosting_site" "metrics" {
  provider = google-beta

  project         = var.project_id
  site_id         = module.contract.hosting_site_id
  deletion_policy = "PREVENT"
}

resource "google_firebase_hosting_custom_domain" "metrics" {
  provider = google-beta

  project               = var.project_id
  site_id               = google_firebase_hosting_site.metrics.site_id
  custom_domain         = "metrics.stoop.build"
  wait_dns_verification = false
  deletion_policy       = "PREVENT"
}

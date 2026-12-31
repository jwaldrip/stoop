resource "google_firestore_database" "reports" {
  project                 = var.project_id
  name                    = "reports"
  location_id             = module.contract.region
  type                    = "FIRESTORE_NATIVE"
  delete_protection_state = "DELETE_PROTECTION_ENABLED"
  deletion_policy         = "PREVENT"
}

resource "google_firestore_field" "reports_expire_at" {
  for_each   = toset(["repos", "names", "runs", "login_states", "login_requests", "logins", "usage", "counted", "seen"])
  project    = var.project_id
  database   = google_firestore_database.reports.name
  collection = each.value
  field      = "expire_at"
  ttl_config {}
  index_config {}
}

resource "google_firestore_field" "reports_record" {
  project    = var.project_id
  database   = google_firestore_database.reports.name
  collection = "runs"
  field      = "record"
  index_config {}
}

resource "google_firebaserules_release" "reports" {
  project      = var.project_id
  name         = "cloud.firestore/reports"
  ruleset_name = google_firebaserules_ruleset.firestore.name
  depends_on   = [google_firestore_database.reports]
}

resource "google_firebase_hosting_site" "reports" {
  provider        = google-beta
  project         = var.project_id
  site_id         = "${var.project_id}-reports"
  deletion_policy = "PREVENT"
}

resource "google_firebase_hosting_custom_domain" "reports" {
  provider              = google-beta
  project               = var.project_id
  site_id               = google_firebase_hosting_site.reports.site_id
  custom_domain         = "reports.stoop.build"
  wait_dns_verification = false
  deletion_policy       = "PREVENT"
}

resource "google_logging_project_exclusion" "reports_hosting_requests" {
  project = var.project_id
  name    = "stoop-reports-hosting-requests"
  filter  = "resource.type=\"firebase_domain\" AND log_id(\"firebasehosting.googleapis.com/webrequests\") AND httpRequest.requestUrl=~\"(?i)^https?://(reports\\\\.stoop\\\\.build|${var.project_id}-reports\\\\.web\\\\.app|${var.project_id}-reports\\\\.firebaseapp\\\\.com)\\\\.?(:[0-9]+)?([/?]|$)\""
}

resource "google_logging_project_exclusion" "reports_requests" {
  project = var.project_id
  name    = "stoop-reports-requests"
  filter  = "resource.type=\"cloud_run_revision\" AND resource.labels.service_name=\"stoop-reports\" AND log_id(\"run.googleapis.com/requests\")"
}


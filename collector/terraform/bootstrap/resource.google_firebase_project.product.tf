resource "google_firebase_project" "product" {
  provider = google-beta

  project = var.project_id

  lifecycle {
    prevent_destroy = true
  }
  depends_on = [time_sleep.apis]
}

resource "google_artifact_registry_repository" "collector" {
  project       = var.project_id
  location      = module.contract.region
  repository_id = module.contract.artifact_repository
  format        = "DOCKER"

  docker_config {
    immutable_tags = true
  }

  deletion_policy = "PREVENT"
  depends_on      = [time_sleep.apis]
}

resource "google_service_account" "runtime" {
  project         = var.project_id
  account_id      = module.contract.runtime_account_id
  display_name    = "Stoop metrics runtime"
  description     = "Runtime identity for the Stoop metrics collector."
  deletion_policy = "PREVENT"

  depends_on = [time_sleep.apis]
}

resource "google_project_iam_member" "runtime_datastore" {
  project = var.project_id
  role    = "roles/datastore.user"
  member  = "serviceAccount:${module.contract.runtime_account_email}"

  depends_on = [google_service_account.runtime]
}

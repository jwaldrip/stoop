output "region" {
  value = "us-central1"
}

output "image_repository" {
  value = "us-central1-docker.pkg.dev/${var.project_id}/collector/stoop-metrics"
}

output "artifact_repository" {
  value = "collector"
}

output "runtime_account_id" {
  value = "stoop-metrics-run"
}

output "runtime_account_email" {
  value = "stoop-metrics-run@${var.project_id}.iam.gserviceaccount.com"
}

output "service_name" {
  value = "stoop-metrics"
}

output "database_name" {
  value = "(default)"
}

output "secret_name" {
  value = "stoop-metrics-pkey"
}

output "scheduler_name" {
  value = "stoop-metrics-totals-refresh"
}

output "logging_exclusion_name" {
  value = "stoop-metrics-requests"
}

output "hosting_site_id" {
  value = "${var.project_id}-metrics"
}

output "public_origin" {
  value = "https://metrics.stoop.build"
}

output "delete_audience" {
  value = "https://metrics.stoop.build/v1/delete"
}

output "product_apis" {
  value = toset([
    "artifactregistry.googleapis.com",
    "cloudscheduler.googleapis.com",
    "firebase.googleapis.com",
    "firebasehosting.googleapis.com",
    "firebaserules.googleapis.com",
    "firestore.googleapis.com",
    "logging.googleapis.com",
    "run.googleapis.com",
    "secretmanager.googleapis.com",
  ])
}

output "deployer_roles" {
  value = toset([
    "roles/serviceusage.serviceUsageAdmin",
    "roles/iam.serviceAccountCreator",
    "roles/iam.serviceAccountUser",
    "roles/resourcemanager.projectIamAdmin",
    "roles/artifactregistry.admin",
    "roles/firebase.editor",
    "roles/datastore.owner",
    "roles/secretmanager.admin",
    "roles/run.admin",
    "roles/cloudscheduler.admin",
    "roles/logging.configWriter",
    "roles/logging.viewer",
  ])
}

output "iam_grant_condition" {
  value = "api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly(['roles/datastore.user'])"
}

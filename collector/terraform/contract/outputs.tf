output "region" {
  value = "us-central1"
}

output "image_repository" {
  value = "us-central1-docker.pkg.dev/${var.project_id}/collector/stoop-metrics"
}

output "artifact_repository" {
  value = "collector"
}

output "bootstrap_account_id" {
  value = "stoop-metrics-bootstrap-apply"
}

output "bootstrap_account_email" {
  value = "stoop-metrics-bootstrap-apply@${var.project_id}.iam.gserviceaccount.com"
}

output "deploy_account_id" {
  value = "stoop-metrics-deploy-apply"
}

output "deploy_account_email" {
  value = "stoop-metrics-deploy-apply@${var.project_id}.iam.gserviceaccount.com"
}

output "plan_account_id" {
  value = "stoop-metrics-plan"
}

output "plan_account_email" {
  value = "stoop-metrics-plan@${var.project_id}.iam.gserviceaccount.com"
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

output "hosting_origin" {
  value = "https://${var.project_id}-metrics.web.app"
}

output "public_origin" {
  value = "https://metrics.stoop.build"
}

output "delete_audience" {
  value = "https://metrics.stoop.build/v1/delete"
}

output "report_audience" {
  value = "https://metrics.stoop.build/v1/reports"
}

output "primary_report_admission" {
  value = "1461965814:43164"
}

output "registry_keep_count" {
  value = 10
}

output "registry_untagged_age" {
  value = "604800s"
}

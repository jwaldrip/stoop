resource "google_logging_project_exclusion" "requests" {
  project = var.project_id
  name    = module.contract.logging_exclusion_name
  filter  = "resource.type=\"cloud_run_revision\" AND resource.labels.service_name=\"${module.contract.service_name}\" AND log_id(\"run.googleapis.com/requests\")"
}

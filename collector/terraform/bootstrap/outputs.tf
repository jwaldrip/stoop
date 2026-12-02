output "image_repository" {
  description = "Image repository path without a tag or digest."
  value       = module.contract.image_repository
}

output "runtime_service_account" {
  description = "Runtime service account email."
  value       = google_service_account.runtime.email
}

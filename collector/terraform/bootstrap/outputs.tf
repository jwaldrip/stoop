output "image_repository" {
  description = "Image repository path without a tag or digest."
  value       = module.contract.image_repository
}

output "hosting_origin" {
  description = "Firebase Hosting default origin."
  value       = module.contract.hosting_origin
}

output "required_dns_updates" {
  description = "DNS updates reported by Firebase Hosting for the custom domain."
  value       = coalesce(google_firebase_hosting_custom_domain.metrics.required_dns_updates, [])
}

output "image_repository" {
  description = "Image repository path without a tag or digest."
  value       = module.contract.image_repository
}

output "hosting_origin" {
  description = "Firebase Hosting default origin."
  value       = module.contract.hosting_origin
}

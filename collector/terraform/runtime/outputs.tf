output "service_uri" {
  description = "Cloud Run service URI used by the scheduler."
  value       = google_cloud_run_v2_service.collector.uri
}

output "hosting_origin" {
  description = "Firebase Hosting default origin."
  value       = google_firebase_hosting_site.metrics.default_url
}

output "public_origin" {
  description = "Public authentication and Hosting origin."
  value       = module.contract.public_origin
}

output "reports_accepted" {
  description = "Whether ordinary reports are accepted."
  value       = var.reports_accepted
}

output "developer_reports_accepted" {
  description = "Whether developer reports are accepted."
  value       = var.developer_reports_accepted
}

output "required_dns_updates" {
  description = "DNS updates reported by Firebase Hosting for the custom domain."
  value       = coalesce(google_firebase_hosting_custom_domain.metrics.required_dns_updates, [])
}

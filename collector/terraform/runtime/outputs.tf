output "service_uri" {
  description = "Cloud Run service URI used by the scheduler."
  value       = google_cloud_run_v2_service.collector.uri
}

output "hosting_origin" {
  description = "Firebase Hosting default origin."
  value       = module.contract.hosting_origin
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

output "reads_accepted" {
  description = "Whether uncached totals reads are accepted."
  value       = var.reads_accepted
}

output "badge_reads_accepted" {
  description = "Whether uncached badge reads are accepted."
  value       = var.badge_reads_accepted
}

output "report_audience" {
  description = "GitHub OIDC audience for report intake."
  value       = module.contract.report_audience
}

output "auth_routes_accepted" {
  description = "Whether authenticated delete requests are accepted."
  value       = var.auth_routes_accepted
}

output "claim_route_accepted" {
  description = "Whether authenticated badge claim requests are accepted."
  value       = var.claim_route_accepted
}

output "hosted_reports_uri" {
  description = "Reports service URI, or empty until the owner provisions its resources."
  value       = var.reports_provisioned ? module.hosted_reports[0].uri : ""
}

output "hosted_reports_publish_accepted" {
  description = "Whether hosted reports publication is enabled."
  value       = var.reports_provisioned && var.reports_publish_accepted
}

output "hosted_reports_views_accepted" {
  description = "Whether hosted reports views are enabled."
  value       = var.reports_provisioned && var.reports_views_accepted
}

output "passes_origin" {
  description = "Canonical passes origin, or empty until the owner provisions its resources."
  value       = var.passes_provisioned ? module.passes[0].origin : ""
}

output "passes_enabled" {
  description = "Whether the pass service accepts authenticated requests."
  value       = var.passes_provisioned && var.passes_enabled
}

resource "google_dns_record_set" "reports" {
  project      = "waldrip-net"
  managed_zone = google_dns_managed_zone.stoop_build.name
  name         = "reports.stoop.build."
  type         = "CNAME"
  ttl          = 300
  rrdatas      = ["stoop-metrics-reports.web.app."]
}

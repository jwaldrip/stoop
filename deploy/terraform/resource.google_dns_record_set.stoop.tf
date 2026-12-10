resource "google_dns_record_set" "stoop_apex_a" {
  project      = "waldrip-net"
  managed_zone = google_dns_managed_zone.stoop_build.name
  name         = "stoop.build."
  type         = "A"
  ttl          = 3600
  rrdatas      = ["185.199.108.153", "185.199.109.153", "185.199.110.153", "185.199.111.153"]

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_dns_record_set" "stoop_apex_aaaa" {
  project      = "waldrip-net"
  managed_zone = google_dns_managed_zone.stoop_build.name
  name         = "stoop.build."
  type         = "AAAA"
  ttl          = 3600
  rrdatas      = ["2606:50c0:8000::153", "2606:50c0:8001::153", "2606:50c0:8002::153", "2606:50c0:8003::153"]

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_dns_record_set" "stoop_www" {
  project      = "waldrip-net"
  managed_zone = google_dns_managed_zone.stoop_build.name
  name         = "www.stoop.build."
  type         = "CNAME"
  ttl          = 300
  rrdatas      = ["jwaldrip.github.io."]

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_dns_record_set" "metrics" {
  project      = "waldrip-net"
  managed_zone = google_dns_managed_zone.stoop_build.name
  name         = "metrics.stoop.build."
  type         = "CNAME"
  ttl          = 300
  rrdatas      = ["stoop-metrics-metrics.web.app."]
}

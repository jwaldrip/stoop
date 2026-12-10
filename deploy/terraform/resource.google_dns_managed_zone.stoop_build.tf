resource "google_dns_managed_zone" "stoop_build" {
  project    = "waldrip-net"
  name       = "stoop-build"
  dns_name   = "stoop.build."
  visibility = "public"

  # The API omits dnssec_config for this unsigned zone. Setting state = "off"
  # would still cause an update on import, so preserve the implicit default.

  lifecycle {
    # The live description is empty, which the provider refuses as input.
    ignore_changes  = [description]
    prevent_destroy = true
  }
}

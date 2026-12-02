resource "google_project_service" "product" {
  for_each = module.contract.product_apis

  project                    = var.project_id
  service                    = each.value
  disable_on_destroy         = false
  disable_dependent_services = false
}

resource "time_sleep" "apis" {
  create_duration = "60s"
  triggers = {
    services = join(",", sort(tolist(module.contract.product_apis)))
  }

  depends_on = [google_project_service.product]
}

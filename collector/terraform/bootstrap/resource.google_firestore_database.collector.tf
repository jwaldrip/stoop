resource "google_firestore_database" "collector" {
  project                 = var.project_id
  name                    = module.contract.database_name
  location_id             = module.contract.region
  type                    = "FIRESTORE_NATIVE"
  delete_protection_state = "DELETE_PROTECTION_ENABLED"
  deletion_policy         = "PREVENT"
}

resource "google_firestore_field" "expire_at" {
  for_each = toset(["jobs", "projects", "pathsets", "passes", "reservations"])

  project    = var.project_id
  database   = google_firestore_database.collector.name
  collection = each.value
  field      = "expire_at"

  ttl_config {}
  index_config {}
}

resource "google_firestore_database" "collector" {
  project                 = var.project_id
  name                    = module.contract.database_name
  location_id             = module.contract.region
  type                    = "FIRESTORE_NATIVE"
  delete_protection_state = "DELETE_PROTECTION_ENABLED"
  deletion_policy         = "PREVENT"

  lifecycle {
    precondition {
      condition = length(local.firestore_index_config.fieldOverrides) == 0 && alltrue([
        for index in local.firestore_index_config.indexes : index.queryScope == "COLLECTION"
      ])
      error_message = "The index JSON must contain only COLLECTION indexes and no field overrides."
    }
  }
}

resource "google_firestore_field" "expire_at" {
  for_each = toset(["jobs", "projects"])

  project    = var.project_id
  database   = google_firestore_database.collector.name
  collection = each.value
  field      = "expire_at"

  ttl_config {}
  index_config {}
}

resource "google_firestore_index" "collector" {
  for_each = local.firestore_indexes

  project     = var.project_id
  database    = google_firestore_database.collector.name
  collection  = each.value.collectionGroup
  query_scope = each.value.queryScope

  dynamic "fields" {
    for_each = each.value.fields
    content {
      field_path = fields.value.fieldPath
      order      = fields.value.order
    }
  }
}

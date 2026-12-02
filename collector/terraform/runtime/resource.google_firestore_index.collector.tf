resource "google_firestore_index" "collector" {
  for_each = local.firestore_indexes

  project     = var.project_id
  database    = module.contract.database_name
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

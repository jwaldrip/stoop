locals {
  firestore_index_config = jsondecode(file("${path.module}/../../internal/store/firestore/indexes.json"))
  firestore_indexes = {
    for index in local.firestore_index_config.indexes :
    "${index.collectionGroup}/${join(",", [for field in index.fields : "${field.fieldPath}:${field.order}"])}" => index
  }
}

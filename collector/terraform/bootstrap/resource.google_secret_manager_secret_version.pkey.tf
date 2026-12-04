data "google_secret_manager_secret" "pkey" {
  project   = var.project_id
  secret_id = module.contract.secret_name
}

ephemeral "random_bytes" "pkey" {
  length = 32
}

resource "google_secret_manager_secret_version" "pkey" {
  secret                 = data.google_secret_manager_secret.pkey.id
  secret_data_wo         = ephemeral.random_bytes.pkey.base64
  secret_data_wo_version = "1"
  is_secret_data_base64  = false
  deletion_policy        = "PREVENT"

  lifecycle {
    postcondition {
      condition     = self.version == "1"
      error_message = "The bootstrap secret version must be version 1."
    }
  }
}

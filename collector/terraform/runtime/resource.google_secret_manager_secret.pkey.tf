data "google_service_account" "runtime" {
  project    = var.project_id
  account_id = module.contract.runtime_account_id
}

resource "google_secret_manager_secret" "pkey" {
  project             = var.project_id
  secret_id           = module.contract.secret_name
  deletion_protection = true

  replication {
    auto {}
  }
}

ephemeral "random_bytes" "pkey" {
  length = 32
}

resource "google_secret_manager_secret_version" "pkey" {
  secret                 = google_secret_manager_secret.pkey.id
  secret_data_wo         = ephemeral.random_bytes.pkey.base64
  secret_data_wo_version = 1
  is_secret_data_base64  = false
  deletion_policy        = "PREVENT"
}

resource "google_secret_manager_secret_iam_member" "runtime" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.pkey.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${module.contract.runtime_account_email}"

  depends_on = [data.google_service_account.runtime]
}

resource "time_sleep" "secret_iam" {
  create_duration = "60s"
  triggers = {
    binding = google_secret_manager_secret_iam_member.runtime.id
  }
}

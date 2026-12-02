mock_provider "google" {
  mock_data "google_service_account" {
    defaults = { email = "stoop-metrics-run@stoop-ci-test.iam.gserviceaccount.com" }
  }

  mock_resource "google_cloud_run_v2_service" {
    defaults = { uri = "https://stoop-metrics-test.run.app" }
  }
}
mock_provider "google-beta" {}
mock_provider "time" {}

variables {
  project_id = "stoop-ci-test"
  image      = "us-central1-docker.pkg.dev/stoop-ci-test/collector/stoop-metrics@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  commit_sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}

run "runtime_resources" {
  command = apply

  assert {
    condition = length(google_firestore_index.collector) == length(local.firestore_index_config.indexes) && alltrue([
      for key, index in google_firestore_index.collector :
      index.collection == local.firestore_indexes[key].collectionGroup &&
      index.query_scope == local.firestore_indexes[key].queryScope &&
      jsonencode([for field in index.fields : { fieldPath = field.field_path, order = field.order }]) == jsonencode(local.firestore_indexes[key].fields)
    ])
    error_message = "Every declared Firestore index must be created with its declared fields."
  }

  assert {
    condition = toset(keys(google_firestore_field.expire_at)) == toset(["jobs", "projects"]) && alltrue([
      for field in google_firestore_field.expire_at :
      field.field == "expire_at" && length(field.ttl_config) == 1 && length(field.index_config) == 1 && length(one(field.index_config).indexes) == 0
    ])
    error_message = "Both collections need TTL and no single-field indexing on expire_at."
  }

  assert {
    condition     = google_firestore_database.collector.deletion_policy == "PREVENT" && google_firestore_database.collector.delete_protection_state == "DELETE_PROTECTION_ENABLED"
    error_message = "Firestore must have both deletion protections."
  }
  assert {
    condition     = google_secret_manager_secret.pkey.deletion_protection && google_secret_manager_secret_version.pkey.deletion_policy == "PREVENT"
    error_message = "The collector secret and version must be protected."
  }
  assert {
    condition     = tostring(google_secret_manager_secret_version.pkey.secret_data_wo_version) == "1"
    error_message = "The write-only secret must use version 1."
  }
  assert {
    condition     = !google_secret_manager_secret_version.pkey.is_secret_data_base64
    error_message = "The secret payload must remain base64 text."
  }

  assert {
    condition     = one(one(google_firebaserules_ruleset.firestore.source).files).content == file("${path.module}/firestore.rules") && file("${path.module}/firestore.rules") == "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /{document=**} {\n      allow read, write: if false;\n    }\n  }\n}\n" && google_firebaserules_release.firestore.name == "cloud.firestore" && google_firebaserules_release.firestore.ruleset_name == google_firebaserules_ruleset.firestore.name
    error_message = "The default database must release the deny-all rules source."
  }

  assert {
    condition     = google_cloud_run_v2_service.collector.ingress == "INGRESS_TRAFFIC_ALL" && google_cloud_run_v2_service.collector.invoker_iam_disabled && !google_cloud_run_v2_service.collector.deletion_protection && google_cloud_run_v2_service.collector.labels["stoop-commit"] == var.commit_sha && one(google_cloud_run_v2_service.collector.template).max_instance_request_concurrency == 80 && one(one(google_cloud_run_v2_service.collector.template).scaling).min_instance_count == 0 && one(one(google_cloud_run_v2_service.collector.template).scaling).max_instance_count == 3
    error_message = "Cloud Run must carry the source revision, public ingress and bounded scaling."
  }

  assert {
    condition     = one(google_cloud_run_v2_service.collector.template).service_account == data.google_service_account.runtime.email && one(google_cloud_run_v2_service.collector.template).timeout == "30s" && one(one(google_cloud_run_v2_service.collector.template).containers).image == var.image && one(one(one(google_cloud_run_v2_service.collector.template).containers).resources).limits["cpu"] == "1" && one(one(one(google_cloud_run_v2_service.collector.template).containers).resources).limits["memory"] == "512Mi" && one(one(one(google_cloud_run_v2_service.collector.template).containers).resources).cpu_idle && google_secret_manager_secret_iam_member.runtime.role == "roles/secretmanager.secretAccessor" && google_secret_manager_secret_iam_member.runtime.member == "serviceAccount:${module.contract.runtime_account_email}"
    error_message = "The collector must use the configured image, bounded resources and the runtime-only secret grant."
  }

  assert {
    condition = toset([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env.name]) == toset([
      "GOOGLE_CLOUD_PROJECT", "FIRESTORE_DATABASE", "REPORTS_ACCEPTED", "DEVELOPER_REPORTS_ACCEPTED", "PUBLIC_ORIGIN", "DELETE_AUDIENCE", "PKEY_SECRET"
    ]) && one([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env if env.name == "PUBLIC_ORIGIN"]).value != one([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env if env.name == "DELETE_AUDIENCE"]).value && one(one(one([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env if env.name == "PKEY_SECRET"]).value_source).secret_key_ref).version == "1"
    error_message = "Cloud Run must receive the exact configuration, separate audiences and K version 1."
  }

  assert {
    condition     = var.reports_accepted && var.developer_reports_accepted && one([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env if env.name == "REPORTS_ACCEPTED"]).value == "true" && one([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env if env.name == "DEVELOPER_REPORTS_ACCEPTED"]).value == "true"
    error_message = "Both report switches default to accepting reports."
  }

  assert {
    condition     = google_cloud_scheduler_job.totals_refresh.schedule == "*/15 * * * *" && google_cloud_scheduler_job.totals_refresh.time_zone == "Etc/UTC" && google_cloud_scheduler_job.totals_refresh.attempt_deadline == "30s" && one(google_cloud_scheduler_job.totals_refresh.retry_config).retry_count == 0 && one(google_cloud_scheduler_job.totals_refresh.http_target).http_method == "GET" && one(google_cloud_scheduler_job.totals_refresh.http_target).uri == "${google_cloud_run_v2_service.collector.uri}/v1/totals" && length(one(google_cloud_scheduler_job.totals_refresh.http_target).oidc_token) == 0 && length(one(google_cloud_scheduler_job.totals_refresh.http_target).oauth_token) == 0
    error_message = "The unauthenticated scheduler must refresh the run.app totals endpoint every 15 minutes."
  }

  assert {
    condition     = google_logging_project_exclusion.requests.filter == "resource.type=\"cloud_run_revision\" AND resource.labels.service_name=\"stoop-metrics\" AND log_id(\"run.googleapis.com/requests\")"
    error_message = "The collector request-log exclusion must match the expected filter."
  }

  assert {
    condition     = google_firebase_hosting_site.metrics.site_id == "stoop-ci-test-metrics" && google_firebase_hosting_site.metrics.deletion_policy == "PREVENT" && google_firebase_hosting_custom_domain.metrics.custom_domain == "metrics.stoop.build" && !google_firebase_hosting_custom_domain.metrics.wait_dns_verification && google_firebase_hosting_custom_domain.metrics.deletion_policy == "PREVENT" && one(one(one(google_firebase_hosting_version.metrics.config).rewrites).run).service_id == google_cloud_run_v2_service.collector.name && one(one(one(google_firebase_hosting_version.metrics.config).rewrites).run).region == module.contract.region && one(one(google_firebase_hosting_version.metrics.config).rewrites).glob == "**"
    error_message = "The protected Hosting site must route all paths to the collector."
  }
}

run "kill_switches" {
  command = plan
  variables {
    reports_accepted           = false
    developer_reports_accepted = false
  }
  assert {
    condition     = one([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env if env.name == "REPORTS_ACCEPTED"]).value == "false" && one([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env if env.name == "DEVELOPER_REPORTS_ACCEPTED"]).value == "false"
    error_message = "Both report switches must propagate false."
  }
}

run "reject_image_tag" {
  command = plan
  variables {
    image = "us-central1-docker.pkg.dev/stoop-ci-test/collector/stoop-metrics:latest"
  }
  expect_failures = [var.image]
}

run "reject_other_project_image" {
  command = plan
  variables {
    image = "us-central1-docker.pkg.dev/other-project/collector/stoop-metrics@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  }
  expect_failures = [var.image]
}

run "reject_bad_commit" {
  command = plan
  variables {
    commit_sha = "not-a-commit"
  }
  expect_failures = [var.commit_sha]
}

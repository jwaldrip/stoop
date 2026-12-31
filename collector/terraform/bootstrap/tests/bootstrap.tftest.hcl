mock_provider "google" {
  mock_data "google_secret_manager_secret" {
    defaults = { id = "projects/stoop-ci-test/secrets/stoop-metrics-pkey" }
  }
  mock_resource "google_secret_manager_secret_version" {
    defaults = { version = "1" }
  }
}
mock_provider "google-beta" {}

variables {
  project_id = "stoop-ci-test"
}

run "bootstrap_resources" {
  command = apply

  assert {
    condition     = google_artifact_registry_repository.collector.format == "DOCKER" && google_artifact_registry_repository.collector.deletion_policy == "PREVENT" && length(google_artifact_registry_repository.collector.docker_config) == 0 && !google_artifact_registry_repository.collector.cleanup_policy_dry_run
    error_message = "The protected Docker registry must use movable protection tags and enforce cleanup."
  }
  assert {
    condition     = length(google_artifact_registry_repository.collector.cleanup_policies) == 3 && one([for policy in google_artifact_registry_repository.collector.cleanup_policies : policy if policy.id == "keep-recent"]).action == "KEEP" && one(one([for policy in google_artifact_registry_repository.collector.cleanup_policies : policy if policy.id == "keep-recent"]).most_recent_versions).keep_count == 10 && one([for policy in google_artifact_registry_repository.collector.cleanup_policies : policy if policy.id == "keep-protected"]).action == "KEEP" && one(one([for policy in google_artifact_registry_repository.collector.cleanup_policies : policy if policy.id == "keep-protected"]).condition).tag_state == "TAGGED" && toset(one(one([for policy in google_artifact_registry_repository.collector.cleanup_policies : policy if policy.id == "keep-protected"]).condition).tag_prefixes) == toset(["serving", "rollback", "candidate"]) && one([for policy in google_artifact_registry_repository.collector.cleanup_policies : policy if policy.id == "delete-untagged"]).action == "DELETE" && one(one([for policy in google_artifact_registry_repository.collector.cleanup_policies : policy if policy.id == "delete-untagged"]).condition).tag_state == "UNTAGGED" && one(one([for policy in google_artifact_registry_repository.collector.cleanup_policies : policy if policy.id == "delete-untagged"]).condition).older_than == "604800s"
    error_message = "Keep the ten latest and protected tagged versions; delete only untagged versions older than seven days."
  }
  assert {
    condition     = google_firestore_database.collector.name == "(default)" && google_firestore_database.collector.type == "FIRESTORE_NATIVE" && google_firestore_database.collector.location_id == "us-central1" && google_firestore_database.collector.deletion_policy == "PREVENT" && google_firestore_database.collector.delete_protection_state == "DELETE_PROTECTION_ENABLED"
    error_message = "The default Firestore database must retain both deletion protections."
  }
  assert {
    condition = toset(keys(google_firestore_field.expire_at)) == toset(["jobs", "projects", "pathsets", "passes", "reservations"]) && alltrue([
      for field in google_firestore_field.expire_at :
      field.field == "expire_at" && length(field.ttl_config) == 1 && length(field.index_config) == 1 && length(one(field.index_config).indexes) == 0
    ])
    error_message = "Every retained collection needs TTL and no single-field indexing on expire_at."
  }
  assert {
    condition     = google_secret_manager_secret_version.pkey.secret == "projects/stoop-ci-test/secrets/stoop-metrics-pkey" && google_secret_manager_secret_version.pkey.version == "1" && google_secret_manager_secret_version.pkey.deletion_policy == "PREVENT" && google_secret_manager_secret_version.pkey.secret_data_wo_version == "1" && !google_secret_manager_secret_version.pkey.is_secret_data_base64
    error_message = "The existing secret must receive protected, write-only version 1 as base64 text."
  }
  assert {
    condition     = one(one(google_firebaserules_ruleset.firestore.source).files).content == file("${path.module}/firestore.rules") && file("${path.module}/firestore.rules") == "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /{document=**} {\n      allow read, write: if false;\n    }\n  }\n}\n" && google_firebaserules_release.firestore.name == "cloud.firestore" && google_firebaserules_release.firestore.ruleset_name == google_firebaserules_ruleset.firestore.name
    error_message = "The default database must release the deny-all rules source."
  }
  assert {
    condition     = google_firebase_hosting_site.metrics.site_id == "stoop-ci-test-metrics" && google_firebase_hosting_site.metrics.deletion_policy == "PREVENT" && google_firebase_hosting_custom_domain.metrics.custom_domain == "metrics.stoop.build" && !google_firebase_hosting_custom_domain.metrics.wait_dns_verification && google_firebase_hosting_custom_domain.metrics.deletion_policy == "PREVENT"
    error_message = "The Hosting site and custom domain must be protected."
  }
  assert {
    condition     = google_logging_project_exclusion.requests.filter == "resource.type=\"cloud_run_revision\" AND resource.labels.service_name=\"stoop-metrics\" AND log_id(\"run.googleapis.com/requests\")"
    error_message = "The collector request-log exclusion must match the expected filter."
  }
  assert {
    condition     = google_firestore_database.reports.name == "reports" && google_firestore_database.reports.deletion_policy == "PREVENT" && google_firestore_database.reports.delete_protection_state == "DELETE_PROTECTION_ENABLED" && google_firebaserules_release.reports.name == "cloud.firestore/reports" && google_firebaserules_release.reports.ruleset_name == google_firebaserules_ruleset.firestore.name
    error_message = "The reports database must be protected and use the deny-all ruleset."
  }
  assert {
    condition     = toset(keys(google_firestore_field.reports_expire_at)) == toset(["repos", "names", "runs", "login_states", "login_requests", "logins", "usage", "counted", "seen"]) && alltrue([for field in google_firestore_field.reports_expire_at : field.database == "reports" && field.field == "expire_at" && length(field.ttl_config) == 1 && length(one(field.index_config).indexes) == 0]) && google_firestore_field.reports_record.database == "reports" && google_firestore_field.reports_record.collection == "runs" && google_firestore_field.reports_record.field == "record" && length(one(google_firestore_field.reports_record.index_config).indexes) == 0
    error_message = "Reports collections must expire and stored records must not be indexed."
  }
  assert {
    condition     = google_firebase_hosting_site.reports.site_id == "stoop-ci-test-reports" && google_firebase_hosting_site.reports.deletion_policy == "PREVENT" && google_firebase_hosting_custom_domain.reports.custom_domain == "reports.stoop.build" && google_firebase_hosting_custom_domain.reports.deletion_policy == "PREVENT"
    error_message = "Reports must have its own protected Hosting site and domain."
  }
  assert {
    condition     = google_logging_project_exclusion.reports_requests.filter == "resource.type=\"cloud_run_revision\" AND resource.labels.service_name=\"stoop-reports\" AND log_id(\"run.googleapis.com/requests\")" && google_logging_project_exclusion.reports_hosting_requests.filter == "resource.type=\"firebase_domain\" AND log_id(\"firebasehosting.googleapis.com/webrequests\") AND httpRequest.requestUrl=~\"(?i)^https?://(reports\\\\.stoop\\\\.build|stoop-ci-test-reports\\\\.web\\\\.app|stoop-ci-test-reports\\\\.firebaseapp\\\\.com)\\\\.?(:[0-9]+)?([/?]|$)\""
    error_message = "Reports request-log exclusions must cover the reports service and Hosting origins only."
  }
}

run "repeat_bootstrap" {
  command = plan
  assert {
    condition     = google_secret_manager_secret_version.pkey.version == "1" && google_secret_manager_secret_version.pkey.secret_data_wo_version == "1"
    error_message = "A repeat plan must retain version 1."
  }
}

run "reject_nonfirst_secret_version" {
  command   = apply
  state_key = "reject_nonfirst_secret_version"
  override_resource {
    target = google_secret_manager_secret_version.pkey
    values = { version = "2" }
  }
  expect_failures = [google_secret_manager_secret_version.pkey]
}

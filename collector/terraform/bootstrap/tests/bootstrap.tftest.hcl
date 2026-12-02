mock_provider "google" {
  mock_data "google_project" {
    defaults = { number = "123456789012" }
  }

  mock_data "google_project_iam_policy" {
    defaults = {
      policy_data = jsonencode({
        bindings = [
          {
            role    = "roles/datastore.user"
            members = ["serviceAccount:stoop-metrics-run@stoop-ci-test.iam.gserviceaccount.com"]
          },
          {
            role    = "roles/resourcemanager.projectIamAdmin"
            members = ["serviceAccount:ci@stoop-ci-test.iam.gserviceaccount.com"]
            condition = {
              expression = "api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly(['roles/datastore.user'])"
            }
          }
        ]
      })
    }
  }
}
mock_provider "google-beta" {}
mock_provider "time" {}

variables {
  project_id     = "stoop-ci-test"
  deployer_email = "ci@stoop-ci-test.iam.gserviceaccount.com"
}

run "bootstrap_resources" {
  command = apply

  assert {
    condition = toset(keys(google_project_service.product)) == module.contract.product_apis && alltrue([
      for service in google_project_service.product : !service.disable_on_destroy && !service.disable_dependent_services
    ])
    error_message = "Only the nine product APIs should be enabled, without disabling them on destroy."
  }

  assert {
    condition     = google_project_iam_member.runtime_datastore.role == "roles/datastore.user" && google_project_iam_member.runtime_datastore.member == "serviceAccount:${module.contract.runtime_account_email}" && google_project_iam_member.runtime_datastore.member != "serviceAccount:${var.deployer_email}"
    error_message = "The sole bootstrap IAM grant must give datastore access to runtime, not the deployer."
  }

  assert {
    condition     = google_artifact_registry_repository.collector.deletion_policy == "PREVENT" && google_service_account.runtime.deletion_policy == "PREVENT" && one(google_artifact_registry_repository.collector.docker_config).immutable_tags
    error_message = "The registry and runtime account must be protected, with immutable image tags."
  }
}

run "reject_compute_editor" {
  command = plan
  override_data {
    target = data.google_project_iam_policy.safety
    values = {
      policy_data = jsonencode({
        bindings = [{ role = "roles/editor", members = ["serviceAccount:123456789012-compute@developer.gserviceaccount.com"] }]
      })
    }
  }
  expect_failures = [data.google_project_iam_policy.safety]
}

run "reject_other_account_owner" {
  command = plan
  override_data {
    target = data.google_project_iam_policy.safety
    values = {
      policy_data = jsonencode({
        bindings = [{ role = "roles/owner", members = ["serviceAccount:other@stoop-ci-test.iam.gserviceaccount.com"] }]
      })
    }
  }
  expect_failures = [data.google_project_iam_policy.safety]
}

run "reject_unconditional_iam_admin" {
  command = plan
  override_data {
    target = data.google_project_iam_policy.safety
    values = {
      policy_data = jsonencode({
        bindings = [{ role = "roles/resourcemanager.projectIamAdmin", members = ["serviceAccount:ci@stoop-ci-test.iam.gserviceaccount.com"] }]
      })
    }
  }
  expect_failures = [data.google_project_iam_policy.safety]
}

run "reject_runtime_owner" {
  command = plan
  override_data {
    target = data.google_project_iam_policy.safety
    values = {
      policy_data = jsonencode({
        bindings = [{ role = "roles/owner", members = ["serviceAccount:stoop-metrics-run@stoop-ci-test.iam.gserviceaccount.com"] }]
      })
    }
  }
  expect_failures = [data.google_project_iam_policy.safety]
}

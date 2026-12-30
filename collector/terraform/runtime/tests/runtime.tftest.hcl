mock_provider "google" {
  mock_resource "google_cloud_run_v2_service" {
    defaults = { uri = "https://stoop-metrics-test.run.app" }
  }
}
mock_provider "google-beta" {}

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
      index.database == "(default)" && index.collection == local.firestore_indexes[key].collectionGroup &&
      index.query_scope == local.firestore_indexes[key].queryScope &&
      jsonencode([for field in index.fields : { fieldPath = field.field_path, order = field.order }]) == jsonencode(local.firestore_indexes[key].fields)
    ])
    error_message = "Every declared Firestore index must be created on the default database."
  }
  assert {
    condition     = google_cloud_run_v2_service.collector.ingress == "INGRESS_TRAFFIC_ALL" && google_cloud_run_v2_service.collector.invoker_iam_disabled && !google_cloud_run_v2_service.collector.default_uri_disabled && !google_cloud_run_v2_service.collector.deletion_protection && google_cloud_run_v2_service.collector.labels["stoop-commit"] == var.commit_sha && one(google_cloud_run_v2_service.collector.template).max_instance_request_concurrency == 80 && one(one(google_cloud_run_v2_service.collector.template).scaling).min_instance_count == 0 && one(one(google_cloud_run_v2_service.collector.template).scaling).max_instance_count == 2
    error_message = "Cloud Run must carry the revision, public ingress and bounded scaling."
  }
  assert {
    condition     = one(google_cloud_run_v2_service.collector.template).service_account == module.contract.runtime_account_email && one(google_cloud_run_v2_service.collector.template).timeout == "30s" && one(one(google_cloud_run_v2_service.collector.template).containers).image == var.image && one(one(one(google_cloud_run_v2_service.collector.template).containers).resources).limits["cpu"] == "1" && one(one(one(google_cloud_run_v2_service.collector.template).containers).resources).limits["memory"] == "512Mi" && one(one(one(google_cloud_run_v2_service.collector.template).containers).resources).cpu_idle
    error_message = "The collector must use the runtime identity, configured image and bounded resources."
  }
  assert {
    condition = toset([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env.name]) == toset([
      "GOOGLE_CLOUD_PROJECT", "FIRESTORE_DATABASE", "REPORTS_ACCEPTED", "DEVELOPER_REPORTS_ACCEPTED", "READS_ACCEPTED", "BADGE_READS_ACCEPTED", "AUTH_ROUTES_ACCEPTED", "CLAIM_ROUTE_ACCEPTED", "PUBLIC_ORIGIN", "DELETE_AUDIENCE", "REPORT_AUDIENCE", "REPORT_DENIED", "PKEY_SECRET"
    ]) && one(one(one([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env if env.name == "PKEY_SECRET"]).value_source).secret_key_ref).secret == "stoop-metrics-pkey" && one(one(one([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env if env.name == "PKEY_SECRET"]).value_source).secret_key_ref).version == "1"
    error_message = "Cloud Run must receive the exact configuration and secret version 1."
  }
  assert {
    condition     = var.reports_accepted && !var.developer_reports_accepted && var.reads_accepted && !var.auth_routes_accepted && !output.auth_routes_accepted && var.claim_route_accepted && output.claim_route_accepted && one([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env if env.name == "REPORTS_ACCEPTED"]).value == "true" && one([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env if env.name == "DEVELOPER_REPORTS_ACCEPTED"]).value == "false" && one([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env if env.name == "READS_ACCEPTED"]).value == "true" && one([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env if env.name == "AUTH_ROUTES_ACCEPTED"]).value == "false" && one([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env if env.name == "CLAIM_ROUTE_ACCEPTED"]).value == "true"
    error_message = "Reports, reads and claims default on while developer reports and delete default off."
  }
  assert {
    condition     = var.badge_reads_accepted && output.badge_reads_accepted && one([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env if env.name == "BADGE_READS_ACCEPTED"]).value == "true" && one([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env if env.name == "REPORT_DENIED"]).value == "none" && one([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env if env.name == "REPORT_AUDIENCE"]).value == "https://metrics.stoop.build/v1/reports" && output.report_audience == "https://metrics.stoop.build/v1/reports"
    error_message = "Badge reads default on, the deny list defaults to none, and the report audience is fixed."
  }
  assert {
    condition     = google_cloud_scheduler_job.totals_refresh.schedule == "*/15 * * * *" && google_cloud_scheduler_job.totals_refresh.time_zone == "Etc/UTC" && google_cloud_scheduler_job.totals_refresh.attempt_deadline == "30s" && length(google_cloud_scheduler_job.totals_refresh.retry_config) == 0 && one(google_cloud_scheduler_job.totals_refresh.http_target).http_method == "GET" && one(google_cloud_scheduler_job.totals_refresh.http_target).uri == "${google_cloud_run_v2_service.collector.uri}/v1/totals" && length(one(google_cloud_scheduler_job.totals_refresh.http_target).oidc_token) == 0 && length(one(google_cloud_scheduler_job.totals_refresh.http_target).oauth_token) == 0
    error_message = "The unauthenticated scheduler must refresh the run.app totals endpoint every 15 minutes."
  }
  assert {
    condition     = google_firebase_hosting_version.metrics.site_id == "stoop-ci-test-metrics" && google_firebase_hosting_release.metrics.site_id == "stoop-ci-test-metrics" && one(one(one(google_firebase_hosting_version.metrics.config).rewrites).run).service_id == google_cloud_run_v2_service.collector.name && one(one(one(google_firebase_hosting_version.metrics.config).rewrites).run).region == module.contract.region && one(one(google_firebase_hosting_version.metrics.config).rewrites).glob == "**"
    error_message = "The Hosting version must route all paths to the collector."
  }
}

run "reports_off" {
  command = plan
  variables {
    reports_accepted = false
  }
  assert {
    condition     = one([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env if env.name == "REPORTS_ACCEPTED"]).value == "false" && output.reports_accepted == false
    error_message = "The report intake switch must be able to turn intake off, in Cloud Run and the output."
  }
}

run "reads_on" {
  command = plan
  variables {
    reads_accepted = true
  }
  assert {
    condition     = one([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env if env.name == "READS_ACCEPTED"]).value == "true" && output.reads_accepted == true
    error_message = "The reads switch must reach Cloud Run and the output."
  }
}

run "badge_reads_on" {
  command = plan
  variables {
    badge_reads_accepted = true
  }
  assert {
    condition     = one([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env if env.name == "BADGE_READS_ACCEPTED"]).value == "true" && output.badge_reads_accepted == true
    error_message = "The badge read switch must reach Cloud Run and the output."
  }
}

run "auth_routes_on" {
  command = plan
  variables {
    auth_routes_accepted = true
  }
  assert {
    condition     = one([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env if env.name == "AUTH_ROUTES_ACCEPTED"]).value == "true" && output.auth_routes_accepted == true
    error_message = "The authenticated route switch must reach Cloud Run and the output."
  }
}

run "denied_reports" {
  command = plan
  variables {
    report_denied        = "repo:123,owner:456"
    claim_route_accepted = false
  }
  assert {
    condition     = one([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env if env.name == "REPORT_DENIED"]).value == "repo:123,owner:456" && !output.claim_route_accepted && one([for env in one(one(google_cloud_run_v2_service.collector.template).containers).env : env if env.name == "CLAIM_ROUTE_ACCEPTED"]).value == "false"
    error_message = "The deny list and claim disable switch must reach the runtime."
  }
}

run "reject_duplicate_denied_entry" {
  command = plan
  variables {
    report_denied = "repo:123,repo:123"
  }
  expect_failures = [var.report_denied]
}

run "reject_invalid_denied_entry" {
  command = plan
  variables {
    report_denied = "*"
  }
  expect_failures = [var.report_denied]
}

run "reject_excess_denied_entries" {
  command = plan
  variables {
    report_denied = join(",", [for id in range(1, 202) : "repo:${id}"])
  }
  expect_failures = [var.report_denied]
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

run "passes_off_by_default_when_provisioned" {
  command = plan
  variables {
    passes_provisioned = true
    project_number     = "123456"
  }
  assert {
    condition     = !var.passes_enabled && !output.passes_enabled && output.passes_origin == "https://stoop-passes-123456.us-central1.run.app"
    error_message = "A provisioned passes service must default to sharing off."
  }
  assert {
    condition = sort(keys(module.passes[0].environment)) == sort([
      "GOOGLE_CLOUD_PROJECT", "FIRESTORE_DATABASE", "PASSES_BUCKET", "PASSES_ORIGIN", "PASSES_ACCOUNT",
      "PASSES_REPOSITORIES", "PASSES_IDLE_DAYS", "PASSES_ENABLED", "PASSES_SEALED",
      "PASSES_JOB_AUDIENCE", "PASSES_PROVIDERS", "PASSES_KEY_RELEASE", "PASSES_KEY_RELEASE_PROVIDERS",
      "PASSES_ADMISSION", "PASSES_OPEN_DAILY_BYTES",
    ])
    error_message = "Default settings must add the proof providers and open admission under its daily ceiling."
  }
}

run "passes_hosted_settings" {
  command = plan
  variables {
    passes_provisioned      = true
    project_number          = "123456"
    passes_session_accepted = true
    passes_deny             = ["42", "gitlab:gitlab.com:42"]
    passes_ci_issuers = {
      gitlab    = { issuers = ["https://gitlab.com"] }
      circleci  = {}
      buildkite = {}
    }
    reports_provisioned      = true
    reports_github_app_id    = "123"
    reports_github_client_id = "Iv1.example"
    reports_owners           = "9999999999999999"
    reports_buildkite        = true
  }
  assert {
    condition     = module.passes[0].environment["PASSES_REPORTS_ACCOUNT"] == "stoop-metrics-reports-run@stoop-ci-test.iam.gserviceaccount.com" && module.hosted_reports[0].environment["REPORTS_PASSES_PINS"] == "https://stoop-passes-123456.us-central1.run.app/v1/pins"
    error_message = "Buildkite reports must pin sources with the pass service."
  }
  assert {
    condition     = module.passes[0].environment["PASSES_JOB_AUDIENCE"] == "https://passes.stoop.build" && module.passes[0].environment["PASSES_DENY"] == "42,gitlab:gitlab.com:42"
    error_message = "Hosted settings must reach the pass service."
  }
  assert {
    condition     = jsondecode(module.passes[0].environment["PASSES_PROVIDERS"]) == jsondecode("{\"buildkite\":{},\"circleci\":{},\"gitlab\":{\"issuers\":[\"https://gitlab.com\"]}}")
    error_message = "Providers must be encoded without unset attributes."
  }
}

run "bitbucket_stays_off_until_named" {
  command = plan
  variables {
    passes_provisioned       = true
    project_number           = "123456"
    passes_session_accepted  = true
    passes_key_release       = true
    reports_provisioned      = true
    reports_github_app_id    = "123"
    reports_github_client_id = "Iv1.example"
    reports_owners           = "9999999999999999"
  }
  assert {
    condition     = !contains(keys(jsondecode(module.passes[0].environment["PASSES_PROVIDERS"])), "bitbucket") && !strcontains(module.passes[0].environment["PASSES_KEY_RELEASE_PROVIDERS"], "bitbucket") && !contains(keys(module.hosted_reports[0].environment), "REPORTS_BITBUCKET") && !contains(keys(module.hosted_reports[0].environment), "REPORTS_BITBUCKET_CLIENT_ID")
    error_message = "Bitbucket must be off by default."
  }
}

run "bitbucket_turns_on_when_named" {
  command = plan
  variables {
    passes_provisioned           = true
    project_number               = "123456"
    passes_session_accepted      = true
    passes_key_release           = true
    passes_key_release_providers = ["github", "bitbucket"]
    passes_ci_issuers            = { bitbucket = {} }
    reports_provisioned          = true
    reports_github_app_id        = "123"
    reports_github_client_id     = "Iv1.example"
    reports_owners               = "9999999999999999"
    reports_bitbucket            = true
    reports_bitbucket_client_id  = "consumer"
  }
  assert {
    condition     = jsondecode(module.passes[0].environment["PASSES_PROVIDERS"]) == jsondecode("{\"bitbucket\":{}}") && module.passes[0].environment["PASSES_KEY_RELEASE_PROVIDERS"] == "github,bitbucket"
    error_message = "A named Bitbucket must reach the pass service."
  }
  assert {
    condition     = module.hosted_reports[0].environment["REPORTS_BITBUCKET"] == "true" && module.hosted_reports[0].environment["REPORTS_BITBUCKET_CLIENT_ID"] == "consumer"
    error_message = "Bitbucket reports and sign-in must reach the reports service."
  }
}

run "stoop_identities_turn_on_when_named" {
  command = plan
  variables {
    passes_provisioned       = true
    project_number           = "123456"
    passes_session_accepted  = true
    passes_ci_issuers        = { stoop = {} }
    reports_provisioned      = true
    reports_github_app_id    = "123"
    reports_github_client_id = "Iv1.example"
    reports_owners           = "9999999999999999"
    reports_issuer           = true
  }
  assert {
    condition     = jsondecode(module.passes[0].environment["PASSES_PROVIDERS"]) == jsondecode("{\"stoop\":{}}")
    error_message = "The pass service must accept Stoop identities when named."
  }
  assert {
    condition     = module.hosted_reports[0].environment["REPORTS_ISSUER"] == "true"
    error_message = "The reports service must issue identities when named."
  }
}

run "a_denied_stoop_key_reaches_the_pass_service" {
  command = plan
  variables {
    passes_provisioned      = true
    project_number          = "123456"
    passes_session_accepted = true
    passes_ci_issuers       = { stoop = { denied_keys = ["AAAAAAAAAAAAAAAAAAAAAA"] } }
  }
  assert {
    condition     = jsondecode(module.passes[0].environment["PASSES_PROVIDERS"]) == jsondecode("{\"stoop\":{\"denied_keys\":[\"AAAAAAAAAAAAAAAAAAAAAA\"]}}")
    error_message = "A denied signing key must reach the pass service."
  }
}

run "passes_open_limits_and_key_release" {
  command = plan
  variables {
    project_number                  = "123456"
    passes_provisioned              = true
    passes_session_accepted         = true
    passes_admission                = "open"
    passes_open_daily_bytes         = 5368709120
    passes_open_quota_bytes         = 2147483648
    passes_open_requests_per_second = 5
    passes_open_ceilings            = { daily_operations = 1000000, max_age_days = 3 }
    passes_max_instances            = 1
    passes_key_release              = true
    passes_key_release_providers    = ["github", "gitlab"]
  }
  assert {
    condition     = module.passes[0].environment["PASSES_OPEN_QUOTA_BYTES"] == "2147483648" && module.passes[0].environment["PASSES_OPEN_REQUESTS_PER_SECOND"] == "5" && module.passes[0].environment["PASSES_KEY_RELEASE"] == "true" && module.passes[0].environment["PASSES_KEY_RELEASE_PROVIDERS"] == "github,gitlab"
    error_message = "Open limits and key release must reach the pass service."
  }
  assert {
    condition     = module.passes[0].environment["PASSES_OPEN_DAILY_OPERATIONS"] == "1000000" && module.passes[0].environment["PASSES_OPEN_MAX_AGE_DAYS"] == "3" && !contains(keys(module.passes[0].environment), "PASSES_OPEN_DAILY_DOWNLOAD_BYTES")
    error_message = "Set open ceilings must reach the pass service, and unset ones must not."
  }
}

run "self_hosted_passes_open_admission" {
  command = plan
  module {
    source = "../passes"
  }
  variables {
    project_number   = "123456"
    enabled          = true
    repositories     = { "123" = {} }
    admission        = "open"
    open_daily_bytes = 10737418240
    ci_issuers       = { gitlab = { issuer = "https://gitlab.example" } }
  }
  assert {
    condition     = output.environment["PASSES_ADMISSION"] == "open" && output.environment["PASSES_OPEN_DAILY_BYTES"] == "10737418240" && output.environment["PASSES_PROVIDERS"] == "{\"gitlab\":{\"issuer\":\"https://gitlab.example\"}}"
    error_message = "Open admission and a single issuer must reach the pass service."
  }
}

run "reject_open_admission_without_ceiling" {
  command = plan
  module {
    source = "../passes"
  }
  variables {
    project_number = "123456"
    enabled        = true
    repositories   = { "123" = {} }
    admission      = "open"
  }
  expect_failures = [google_cloud_run_v2_service.passes]
}

run "reject_two_gitlab_issuer_forms" {
  command = plan
  module {
    source = "../passes"
  }
  variables {
    project_number = "123456"
    enabled        = true
    repositories   = { "123" = {} }
    ci_issuers     = { gitlab = { issuer = "https://gitlab.com", issuers = ["https://gitlab.com"] } }
  }
  expect_failures = [var.ci_issuers]
}

run "hosted_passes_without_usage_limits" {
  command = plan
  variables {
    passes_provisioned = true
    passes_enabled     = true
    project_number     = "123456"
  }
  assert {
    condition     = output.passes_origin == "https://stoop-passes-123456.us-central1.run.app" && output.passes_enabled
    error_message = "The enabled passes service must publish its expected origin."
  }
  assert {
    condition     = length(var.passes_repositories) == 56 && sha256(module.passes[0].repositories_env) == "2823b77621accd0c361b991b6c3a3c44a761fc2df7d7aec8738fa20eaea75794"
    error_message = "Only the approved repositories may share hosted passes, all without byte quotas."
  }
  assert {
    condition     = module.passes[0].requests_per_second_env == null
    error_message = "The managed pass service must omit the request rate."
  }
  assert {
    condition     = module.passes[0].idle_days_env == "5"
    error_message = "The hosted pass service must apply the five-day inactivity policy."
  }
}

run "passes_off_with_repository_quotas" {
  command = plan
  variables {
    passes_provisioned = true
    passes_enabled     = false
    project_number     = "123456"
    passes_repositories = {
      "1278135054" = {}
      "1461965814" = { quota_bytes = 2147483648 }
    }
  }
  assert {
    condition     = !output.passes_enabled && module.passes[0].repositories_env == jsonencode({ "1278135054" = null, "1461965814" = 2147483648 })
    error_message = "A changed upload allowance must not prevent disabling passes."
  }
}

run "self_hosted_passes_explicit_limits" {
  command = plan
  module {
    source = "../passes"
  }
  variables {
    project_number      = "123456"
    enabled             = true
    requests_per_second = 20
    repositories        = { "123" = {}, "456" = { quota_bytes = 2147483648 } }
  }
  assert {
    condition     = output.requests_per_second_env == "20" && output.repositories_env == jsonencode({ "123" = null, "456" = 2147483648 })
    error_message = "Self-hosted passes must honor explicit limits without capping other repositories."
  }
}

run "self_hosted_passes_null_rate" {
  command = plan
  module {
    source = "../passes"
  }
  variables {
    project_number      = "123456"
    enabled             = true
    requests_per_second = null
    repositories        = { "123" = {} }
  }
  assert {
    condition     = !contains([for e in one(one(google_cloud_run_v2_service.passes.template).containers).env : e.name], "PASSES_REQUESTS_PER_SECOND")
    error_message = "A null rate must omit the environment entry entirely."
  }
}

run "reject_zero_pass_rate" {
  command = plan
  module {
    source = "../passes"
  }
  variables {
    project_number      = "123456"
    enabled             = true
    requests_per_second = 0
    repositories        = { "123" = {} }
  }
  expect_failures = [var.requests_per_second]
}

run "reject_excess_pass_rate" {
  command = plan
  module {
    source = "../passes"
  }
  variables {
    project_number      = "123456"
    enabled             = true
    requests_per_second = 31
    repositories        = { "123" = {} }
  }
  expect_failures = [var.requests_per_second]
}

run "reject_fractional_pass_rate" {
  command = plan
  module {
    source = "../passes"
  }
  variables {
    project_number      = "123456"
    enabled             = true
    requests_per_second = 1.5
    repositories        = { "123" = {} }
  }
  expect_failures = [var.requests_per_second]
}

run "reject_zero_self_hosted_allowance" {
  command = plan
  module {
    source = "../passes"
  }
  variables {
    project_number = "123456"
    enabled        = true
    repositories   = { "123" = { quota_bytes = 0 } }
  }
  expect_failures = [var.repositories]
}

run "reject_fractional_self_hosted_allowance" {
  command = plan
  module {
    source = "../passes"
  }
  variables {
    project_number = "123456"
    enabled        = true
    repositories   = { "123" = { quota_bytes = 1.5 } }
  }
  expect_failures = [var.repositories]
}

run "reject_overflowing_self_hosted_allowance" {
  command = plan
  module {
    source = "../passes"
  }
  variables {
    project_number = "123456"
    enabled        = true
    repositories   = { "123" = { quota_bytes = 9223372036854775808 } }
  }
  expect_failures = [var.repositories]
}

run "reject_invalid_repository_id" {
  command = plan
  variables {
    passes_repositories = { "0123" = {} }
  }
  expect_failures = [var.passes_repositories]
}

run "hosted_reports_isolated" {
  command = apply
  variables {
    reports_provisioned      = true
    reports_github_app_id    = "123"
    reports_github_client_id = "Iv1.example"
    reports_owners           = "9999999999999999"
  }

  assert {
    condition     = module.hosted_reports[0].uri != null
    error_message = "The provisioned reports module must expose its service URI."
  }
  assert {
    condition     = output.hosted_reports_publish_accepted && output.hosted_reports_views_accepted
    error_message = "The provisioned service must accept reports and serve history."
  }
}

run "hosted_reports_disabled" {
  command = plan
  variables {
    reports_provisioned      = true
    reports_github_app_id    = "123"
    reports_github_client_id = "Iv1.example"
    reports_owners           = "9999999999999999"
    reports_publish_accepted = false
    reports_views_accepted   = false
  }
  assert {
    condition     = length(module.hosted_reports) == 1 && !output.hosted_reports_publish_accepted && !output.hosted_reports_views_accepted
    error_message = "Disabling both routes must leave the isolated service provisioned."
  }
}

run "reports_max_owners" {
  command = plan
  variables {
    reports_provisioned      = true
    reports_github_app_id    = "123"
    reports_github_client_id = "Iv1.example"
    reports_owners           = join(",", range(1, 101))
  }
}

run "reports_max_repositories" {
  command = plan
  variables {
    reports_provisioned      = true
    reports_github_app_id    = "123"
    reports_github_client_id = "Iv1.example"
    reports_owners           = "1,2"
    reports_repositories     = join(",", [for id in range(1, 101) : "43/${id}"])
  }
}

run "reports_unprovisioned_repositories" {
  command = plan
  variables {
    reports_repositories = "43/9"
  }
  expect_failures = [var.reports_repositories]
}

run "reports_malformed_repository_pair" {
  command = plan
  variables {
    reports_provisioned  = true
    reports_owners       = "1,2"
    reports_repositories = "43"
  }
  expect_failures = [var.reports_repositories]
}

run "reports_noncanonical_repository_id" {
  command = plan
  variables {
    reports_provisioned  = true
    reports_owners       = "1,2"
    reports_repositories = "43/09"
  }
  expect_failures = [var.reports_repositories]
}

run "reports_invalid_repository_owner_width" {
  command = plan
  variables {
    reports_provisioned  = true
    reports_owners       = "1,2"
    reports_repositories = "10000000000000000/9"
  }
  expect_failures = [var.reports_repositories]
}

run "reports_duplicate_repository" {
  command = plan
  variables {
    reports_provisioned  = true
    reports_owners       = "1,2"
    reports_repositories = "43/9,44/9"
  }
  expect_failures = [var.reports_repositories]
}

run "reports_overlapping_owner" {
  command = plan
  variables {
    reports_provisioned  = true
    reports_owners       = "1,2"
    reports_repositories = "43/9,2/10"
  }
  expect_failures = [var.reports_repositories]
}

run "reports_too_many_repositories" {
  command = plan
  variables {
    reports_provisioned  = true
    reports_owners       = "1,2"
    reports_repositories = join(",", [for id in range(1, 102) : "43/${id}"])
  }
  expect_failures = [var.reports_repositories]
}

run "reports_too_many_owners" {
  command = plan
  variables {
    reports_provisioned = true
    reports_owners      = join(",", range(1, 102))
  }
  expect_failures = [var.reports_owners]
}

run "reports_missing_owners" {
  command = plan
  variables {
    reports_provisioned = true
  }
  expect_failures = [var.reports_owners]
}

run "reports_unprovisioned_owners" {
  command = plan
  variables {
    reports_owners = "1"
  }
  expect_failures = [var.reports_owners]
}

run "reports_duplicate_owners" {
  command = plan
  variables {
    reports_provisioned = true
    reports_owners      = "1,2,1"
  }
  expect_failures = [var.reports_owners]
}

run "reports_invalid_owner_width" {
  command = plan
  variables {
    reports_provisioned = true
    reports_owners      = "10000000000000000"
  }
  expect_failures = [var.reports_owners]
}

run "reports_noncanonical_owner" {
  command = plan
  variables {
    reports_provisioned = true
    reports_owners      = "01,2"
  }
  expect_failures = [var.reports_owners]
}

run "reports_owner_whitespace" {
  command = plan
  variables {
    reports_provisioned = true
    reports_owners      = "1, 2"
  }
  expect_failures = [var.reports_owners]
}

run "reports_trailing_separator" {
  command = plan
  variables {
    reports_provisioned = true
    reports_owners      = "1,"
  }
  expect_failures = [var.reports_owners]
}

run "hosted_reports_module_contract" {
  command = plan
  module {
    source = "../reports"
  }
  variables {
    project_id       = "stoop-ci-test"
    image            = "us-central1-docker.pkg.dev/stoop-ci-test/collector/stoop-metrics@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    commit_sha       = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    publish_accepted = false
    views_accepted   = false
    github_app_id    = "123"
    github_client_id = "client123"
    owners           = "1,2,3"
  }
  assert {
    condition     = one([for e in one(one(google_cloud_run_v2_service.reports.template).containers).env : e.value if e.name == "REPORTS_OWNERS"]) == var.owners
    error_message = "Reports must receive the configured owner list."
  }
  assert {
    condition     = !contains([for e in one(one(google_cloud_run_v2_service.reports.template).containers).env : e.name], "REPORTS_REPOSITORIES")
    error_message = "Reports must omit the repository list when empty."
  }
  assert {
    condition     = length([for e in one(one(google_cloud_run_v2_service.reports.template).containers).env : e.name if contains(["REPORTS_GITLAB", "REPORTS_CIRCLECI", "REPORTS_BUILDKITE", "REPORTS_PROJECTS"], e.name)]) == 0
    error_message = "Providers beyond GitHub must be off by default."
  }
  assert {
    condition     = google_cloud_run_v2_service.reports.deletion_protection && google_cloud_run_v2_service.reports.name == "stoop-reports" && one(google_cloud_run_v2_service.reports.template).service_account == "stoop-metrics-reports-run@stoop-ci-test.iam.gserviceaccount.com" && one(one(google_cloud_run_v2_service.reports.template).scaling).max_instance_count == 1
    error_message = "Reports must use its protected, bounded, separate service identity."
  }
  assert {
    condition     = one(one(google_cloud_run_v2_service.reports.template).containers).image == var.image && one(one(one(google_cloud_run_v2_service.reports.template).containers).command) == "/stoop-reports" && one([for e in one(one(google_cloud_run_v2_service.reports.template).containers).env : e.value if e.name == "FIRESTORE_DATABASE"]) == "reports"
    error_message = "Reports must use the reviewed image, reports entrypoint, and isolated database."
  }
  assert {
    condition     = alltrue([for e in one(one(google_cloud_run_v2_service.reports.template).containers).env : e.value == "false" if contains(["PUBLISH_ACCEPTED", "VIEWS_ACCEPTED"], e.name)])
    error_message = "Both switches must be off."
  }
  assert {
    condition     = alltrue([for e in one(one(google_cloud_run_v2_service.reports.template).containers).env : one(one(e.value_source).secret_key_ref).version == "1" if contains(["APP_KEY", "OAUTH_SECRET", "SESSION_KEY"], e.name)])
    error_message = "Every secret must use version 1."
  }
}

run "hosted_reports_module_repositories" {
  command = plan
  module {
    source = "../reports"
  }
  variables {
    publish_accepted = true
    views_accepted   = true
    github_app_id    = "123"
    github_client_id = "client123"
    owners           = "1,2"
    repositories     = "43/9,43/10"
  }
  assert {
    condition     = one([for e in one(one(google_cloud_run_v2_service.reports.template).containers).env : e.value if e.name == "REPORTS_REPOSITORIES"]) == var.repositories
    error_message = "Reports must receive the configured private repository list."
  }
}

run "hosted_reports_module_providers" {
  command = plan
  module {
    source = "../reports"
  }
  variables {
    project_id       = "test-project"
    image            = "us-central1-docker.pkg.dev/test-project/collector/stoop-metrics@sha256:0000000000000000000000000000000000000000000000000000000000000000"
    commit_sha       = "0000000000000000000000000000000000000000"
    publish_accepted = false
    views_accepted   = false
    github_app_id    = "123"
    github_client_id = "client123"
    owners           = "1,2,3"
    gitlab           = { "gitlab.com" = "app-id" }
    circleci         = true
    projects         = ["gitlab:gitlab.com:42"]
  }
  assert {
    condition     = jsondecode(one([for e in one(one(google_cloud_run_v2_service.reports.template).containers).env : e.value if e.name == "REPORTS_GITLAB"]))["gitlab.com"] == "app-id" && one([for e in one(one(google_cloud_run_v2_service.reports.template).containers).env : e.value if e.name == "REPORTS_CIRCLECI"]) == "true" && one([for e in one(one(google_cloud_run_v2_service.reports.template).containers).env : e.value if e.name == "REPORTS_PROJECTS"]) == "gitlab:gitlab.com:42" && !contains([for e in one(one(google_cloud_run_v2_service.reports.template).containers).env : e.name], "REPORTS_BUILDKITE")
    error_message = "Reports must receive exactly the configured providers."
  }
}

run "reject_nonpositive_repository_quota" {
  command = plan
  variables {
    passes_repositories = { "123" = { quota_bytes = 0 } }
  }
  expect_failures = [var.passes_repositories]
}

run "reject_fractional_repository_quota" {
  command = plan
  variables {
    passes_repositories = { "123" = { quota_bytes = 1.5 } }
  }
  expect_failures = [var.passes_repositories]
}

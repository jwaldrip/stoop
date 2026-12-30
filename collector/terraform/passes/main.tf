variable "project_id" { type = string }
variable "project_number" {
  type = string
  validation {
    condition     = can(regex("^[0-9]+$", var.project_number))
    error_message = "project_number must be numeric."
  }
}
variable "image" { type = string }
variable "commit_sha" { type = string }
variable "enabled" { type = bool }
variable "sealed" {
  type    = bool
  default = false
}
variable "requests_per_second" {
  description = "Optional per-repository request rate. Omit it to disable request and use rate limits."
  type        = number
  default     = null
  validation {
    condition = var.requests_per_second == null ? true : (
      var.requests_per_second >= 1 && var.requests_per_second <= 30 &&
      floor(var.requests_per_second) == var.requests_per_second
    )
    error_message = "The pass request rate must be an integer from 1 through 30 when set."
  }
}
variable "idle_days" {
  description = "Expire an unused pass this many days after publication or the last reported skip."
  type        = number
  default     = 7
  nullable    = false
  validation {
    condition     = var.idle_days >= 1 && var.idle_days <= 7 && floor(var.idle_days) == var.idle_days
    error_message = "Pass inactivity must be a whole number of days from 1 through 7."
  }
}
variable "repositories" {
  description = "Admitted repositories and their optional upload allowances in bytes. A null allowance leaves uploads uncapped."
  type = map(object({
    quota_bytes = optional(number)
  }))
  validation {
    condition     = alltrue([for id in keys(var.repositories) : can(regex("^[1-9][0-9]{0,19}$", id)) || can(regex("^gitlab:[a-z0-9.-]+(:[0-9]+)?:[1-9][0-9]{0,19}$", id)) || can(regex("^((buildkite|bitbucket):[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|circleci:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:[a-z0-9.-]+(:[0-9]+)?(~[A-Za-z0-9_.-]+)+)$", id))])
    error_message = "Repository keys must be valid provider-scoped tenant identifiers."
  }
  validation {
    condition = alltrue([
      for repo in values(var.repositories) : repo.quota_bytes == null ? true : (
        repo.quota_bytes > 0 && repo.quota_bytes <= 9223372036854775807 &&
        floor(repo.quota_bytes) == repo.quota_bytes
      )
    ])
    error_message = "Upload allowances must be positive, integral 64-bit byte counts when set."
  }
}
variable "ci_issuers" {
  description = "Providers accepted beside GitHub. GitLab takes one issuer or a list of issuers. CircleCI without org_id accepts its root issuer for any organization."
  type = object({
    gitlab    = optional(object({ issuer = optional(string), issuers = optional(list(string)) }))
    circleci  = optional(object({ org_id = optional(string) }))
    buildkite = optional(object({}))
    bitbucket = optional(object({}))
    stoop     = optional(object({ denied_keys = optional(list(string)) }))
  })
  default = {}
  validation {
    condition     = var.ci_issuers.gitlab == null ? true : (var.ci_issuers.gitlab.issuer == null) != (var.ci_issuers.gitlab.issuers == null)
    error_message = "Set exactly one of the GitLab issuer and issuers."
  }
  validation {
    condition     = alltrue([for kid in try(coalesce(var.ci_issuers.stoop.denied_keys, []), []) : can(regex("^[A-Za-z0-9_-]{22}$", kid))])
    error_message = "A denied Stoop key is named by the 22 character ID in the reports service's published key set."
  }
}
variable "job_audience" {
  description = "Second accepted token audience, for hosted clients. Setting it also serves /v1/session and pins each tenant's source."
  type        = string
  default     = null
  validation {
    condition     = var.job_audience == null ? true : can(regex("^https://[a-z0-9.-]+$", var.job_audience))
    error_message = "The job audience must be an HTTPS origin."
  }
}
variable "admission" {
  description = "allowlist admits the listed repositories. open also admits any verified project, on fixed per-project limits."
  type        = string
  default     = "allowlist"
  nullable    = false
  validation {
    condition     = contains(["allowlist", "open"], var.admission)
    error_message = "Admission must be allowlist or open."
  }
}
variable "open_daily_bytes" {
  description = "Upload bytes all unlisted projects share per UTC date. Required for open admission."
  type        = number
  default     = null
  validation {
    condition     = var.open_daily_bytes == null ? true : var.open_daily_bytes > 0 && var.open_daily_bytes <= 9223372036854775807 && floor(var.open_daily_bytes) == var.open_daily_bytes
    error_message = "The open daily byte ceiling must be a positive, integral 64-bit byte count."
  }
}
variable "open_ceilings" {
  description = "Daily limits of unlisted projects; an unset field keeps the server's default."
  type = object({
    daily_operations            = optional(number)
    daily_download_bytes        = optional(number)
    tenant_daily_operations     = optional(number)
    tenant_daily_download_bytes = optional(number)
    max_age_days                = optional(number)
  })
  default  = {}
  nullable = false
  validation {
    condition     = alltrue([for value in values(var.open_ceilings) : value == null ? true : value >= 1 && floor(value) == value])
    error_message = "Open ceilings must be positive whole numbers."
  }
}
variable "reports_account" {
  description = "The reports service's account, which may pin Buildkite sources at /v1/pins."
  type        = string
  default     = null
}
variable "deny" {
  description = "Tenant keys refused even when listed."
  type        = list(string)
  default     = []
  nullable    = false
  validation {
    condition     = alltrue([for id in var.deny : can(regex("^([1-9][0-9]{0,19}|gitlab:[a-z0-9.-]+(:[0-9]+)?:[1-9][0-9]{0,19}|(buildkite|bitbucket):[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|circleci:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(:[a-z0-9.-]+(:[0-9]+)?(~[A-Za-z0-9_.-]+)+)?)$", id))])
    error_message = "Deny entries must be tenant identifiers."
  }
}

variable "open_quota_bytes" {
  description = "Upload bytes each unlisted project may reserve over ten UTC dates under open admission."
  type        = number
  default     = 1073741824
  nullable    = false
  validation {
    condition     = var.open_quota_bytes > 0 && var.open_quota_bytes <= 9223372036854775807 && floor(var.open_quota_bytes) == var.open_quota_bytes
    error_message = "The open project quota must be a positive, integral 64-bit byte count."
  }
}
variable "open_requests_per_second" {
  description = "Requests per second for each unlisted project, with a 60 request burst."
  type        = number
  default     = 10
  nullable    = false
  validation {
    condition     = var.open_requests_per_second >= 1 && var.open_requests_per_second <= 30 && floor(var.open_requests_per_second) == var.open_requests_per_second
    error_message = "The open request rate must be an integer from 1 through 30."
  }
}
variable "max_instances" {
  description = "Cloud Run instance cap, which bounds the service's compute and Firestore spending."
  type        = number
  default     = 1
  nullable    = false
  validation {
    condition     = var.max_instances >= 1 && floor(var.max_instances) == var.max_instances
    error_message = "The instance cap must be a positive integer."
  }
}
variable "key_release" {
  description = "Give a public project without its own key a key held by the service, through /v1/session."
  type        = bool
  default     = false
  nullable    = false
}
variable "key_release_providers" {
  description = "Providers whose public projects may be given a key."
  type        = list(string)
  default     = ["github", "gitlab", "circleci", "buildkite"]
  nullable    = false
  validation {
    condition     = length(var.key_release_providers) > 0 && alltrue([for name in var.key_release_providers : contains(["github", "gitlab", "circleci", "buildkite", "bitbucket"], name)])
    error_message = "Key release providers are github, gitlab, circleci, buildkite and bitbucket."
  }
}

locals {
  service_account = "stoop-metrics-passes-run@${var.project_id}.iam.gserviceaccount.com"
  origin          = "https://stoop-passes-${var.project_number}.us-central1.run.app"
  ci_issuers = {
    for name, provider in var.ci_issuers : name => { for key, value in provider : key => value if value != null }
    if provider != null
  }
  # Settings left at their default add no environment entry.
  hosted_env = merge(
    var.job_audience == null ? {} : { PASSES_JOB_AUDIENCE = var.job_audience },
    var.reports_account == null ? {} : { PASSES_REPORTS_ACCOUNT = var.reports_account },
    var.admission == "allowlist" ? {} : { PASSES_ADMISSION = var.admission },
    var.open_daily_bytes == null ? {} : { PASSES_OPEN_DAILY_BYTES = format("%.0f", var.open_daily_bytes) },
    length(var.deny) == 0 ? {} : { PASSES_DENY = join(",", var.deny) },
    var.open_quota_bytes == 1073741824 ? {} : { PASSES_OPEN_QUOTA_BYTES = format("%.0f", var.open_quota_bytes) },
    var.open_requests_per_second == 10 ? {} : { PASSES_OPEN_REQUESTS_PER_SECOND = tostring(var.open_requests_per_second) },
    { for name, value in {
      PASSES_OPEN_DAILY_OPERATIONS            = var.open_ceilings.daily_operations
      PASSES_OPEN_DAILY_DOWNLOAD_BYTES        = var.open_ceilings.daily_download_bytes
      PASSES_OPEN_TENANT_DAILY_OPERATIONS     = var.open_ceilings.tenant_daily_operations
      PASSES_OPEN_TENANT_DAILY_DOWNLOAD_BYTES = var.open_ceilings.tenant_daily_download_bytes
      PASSES_OPEN_MAX_AGE_DAYS                = var.open_ceilings.max_age_days
    } : name => format("%.0f", value) if value != null },
    var.key_release ? { PASSES_KEY_RELEASE = "true", PASSES_KEY_RELEASE_PROVIDERS = join(",", var.key_release_providers) } : {},
  )
}

resource "google_cloud_run_v2_service" "passes" {
  project              = var.project_id
  name                 = "stoop-passes"
  location             = "us-central1"
  ingress              = "INGRESS_TRAFFIC_ALL"
  invoker_iam_disabled = true
  default_uri_disabled = false
  deletion_protection  = false
  labels = {
    stoop-commit = var.commit_sha
  }

  lifecycle {
    precondition {
      condition     = var.admission != "open" || var.open_daily_bytes != null
      error_message = "Open admission requires a daily byte ceiling."
    }
    precondition {
      condition     = !var.key_release || (var.job_audience != null && var.sealed)
      error_message = "Key release requires job sessions and sealing."
    }
  }

  template {
    service_account                  = local.service_account
    timeout                          = "60s"
    max_instance_request_concurrency = 10
    scaling {
      min_instance_count = 0
      max_instance_count = var.max_instances
    }
    containers {
      image   = var.image
      command = ["/stoop-passes"]
      resources {
        limits = {
          cpu    = "1"
          memory = "512Mi"
        }
        cpu_idle = true
      }
      env {
        name  = "GOOGLE_CLOUD_PROJECT"
        value = var.project_id
      }
      env {
        name  = "FIRESTORE_DATABASE"
        value = "(default)"
      }
      env {
        name  = "PASSES_BUCKET"
        value = "${var.project_id}-passes"
      }
      env {
        name  = "PASSES_ORIGIN"
        value = local.origin
      }
      env {
        name  = "PASSES_ACCOUNT"
        value = local.service_account
      }
      env {
        name  = "PASSES_REPOSITORIES"
        value = jsonencode({ for id, repo in var.repositories : id => repo.quota_bytes })
      }
      dynamic "env" {
        for_each = var.requests_per_second == null ? [] : [var.requests_per_second]
        content {
          name  = "PASSES_REQUESTS_PER_SECOND"
          value = tostring(env.value)
        }
      }
      env {
        name  = "PASSES_IDLE_DAYS"
        value = tostring(var.idle_days)
      }
      # Preserve the GitHub-only deployment's existing environment.
      dynamic "env" {
        for_each = length(local.ci_issuers) == 0 ? [] : [jsonencode(local.ci_issuers)]
        content {
          name  = "PASSES_PROVIDERS"
          value = env.value
        }
      }
      dynamic "env" {
        for_each = local.hosted_env
        content {
          name  = env.key
          value = env.value
        }
      }
      env {
        name  = "PASSES_ENABLED"
        value = tostring(var.enabled)
      }
      env {
        name  = "PASSES_SEALED"
        value = tostring(var.sealed)
      }
    }
  }
}

output "uri" { value = google_cloud_run_v2_service.passes.uri }
output "origin" { value = local.origin }
output "environment" {
  value = { for env in one(one(google_cloud_run_v2_service.passes.template).containers).env : env.name => env.value }
}
output "requests_per_second_env" {
  value = one([for env in one(one(google_cloud_run_v2_service.passes.template).containers).env : env.value if env.name == "PASSES_REQUESTS_PER_SECOND"])
}
output "idle_days_env" {
  value = one([for env in one(one(google_cloud_run_v2_service.passes.template).containers).env : env.value if env.name == "PASSES_IDLE_DAYS"])
}
output "repositories_env" {
  value = one([for env in one(one(google_cloud_run_v2_service.passes.template).containers).env : env.value if env.name == "PASSES_REPOSITORIES"])
}

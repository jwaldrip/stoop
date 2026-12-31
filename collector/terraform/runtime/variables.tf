variable "project_id" {
  description = "Dedicated Google Cloud project ID."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.project_id))
    error_message = "project_id must be a valid 6 to 30 character Google Cloud project ID."
  }
}

variable "image" {
  description = "Collector image in this project's repository, pinned by SHA-256 digest."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^us-central1-docker\\.pkg\\.dev/${var.project_id}/collector/stoop-metrics@sha256:[0-9a-f]{64}$", var.image))
    error_message = "image must be the collector repository in project_id, pinned to a SHA-256 digest."
  }
}

variable "commit_sha" {
  description = "Full source commit deployed by the image."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[0-9a-f]{40}$", var.commit_sha))
    error_message = "commit_sha must be a full lowercase 40-character Git commit."
  }
}

variable "reports_accepted" {
  description = "Accept CI reports from admitted GitHub workflows. Set false to stop intake. The plan guard refuses active routes on a created or replaced service."
  type        = bool
  nullable    = false
  default     = true
}

variable "developer_reports_accepted" {
  description = "Accept developer reports; set false to return 410."
  type        = bool
  nullable    = false
  default     = false
}

variable "reads_accepted" {
  description = "Accept uncached totals reads; set false to return 410."
  type        = bool
  nullable    = false
  default     = true
}

variable "badge_reads_accepted" {
  description = "Accept uncached badge reads; set false to return 410."
  type        = bool
  nullable    = false
  default     = true
}

variable "auth_routes_accepted" {
  description = "Accept authenticated delete requests; set false to return 410."
  type        = bool
  nullable    = false
  default     = false
}

variable "claim_route_accepted" {
  description = "Accept authenticated badge claim requests; set false to return 410."
  type        = bool
  nullable    = false
  default     = true
}

variable "report_denied" {
  description = "Optional comma-separated denied repository and owner IDs, or none."
  type        = string
  sensitive   = true
  nullable    = false
  default     = ""

  validation {
    condition = var.report_denied == "" || var.report_denied == "none" ? true : (
      length(split(",", var.report_denied)) <= 200 &&
      alltrue([for entry in split(",", var.report_denied) : can(regex("^(repo|owner):[1-9][0-9]*$", entry))]) &&
      length(distinct(split(",", var.report_denied))) == length(split(",", var.report_denied))
    )
    error_message = "report_denied must be none or at most 200 unique repo:<id> or owner:<id> entries."
  }
}

variable "project_number" {
  description = "Project number used to form the canonical passes service origin."
  type        = string
  default     = ""
}

variable "reports_provisioned" {
  description = "Whether the owner has provisioned the isolated hosted reports resources."
  type        = bool
  default     = false
}

variable "reports_publish_accepted" {
  description = "Whether the isolated hosted reports service accepts publications."
  type        = bool
  default     = true
}

variable "reports_views_accepted" {
  description = "Whether the isolated hosted reports service serves views."
  type        = bool
  default     = true
}

variable "reports_github_app_id" {
  description = "GitHub App ID for the isolated hosted reports service."
  type        = string
  default     = ""
  validation {
    condition     = var.reports_github_app_id == "" || can(regex("^[1-9][0-9]*$", var.reports_github_app_id))
    error_message = "The reports GitHub App ID must be empty or a positive integer."
  }
}

variable "reports_github_client_id" {
  description = "GitHub OAuth client ID for the isolated hosted reports service."
  type        = string
  default     = ""
  validation {
    condition     = var.reports_github_client_id == "" || can(regex("^[A-Za-z0-9_][A-Za-z0-9_.-]*$", var.reports_github_client_id))
    error_message = "The reports GitHub client ID must be empty or a valid client identifier."
  }
}

variable "reports_owners" {
  description = "Comma-separated GitHub repository owner account IDs for hosted reports."
  type        = string
  sensitive   = true
  default     = ""
  validation {
    condition = var.reports_provisioned ? (
      length(split(",", var.reports_owners)) <= 100 &&
      length(distinct(split(",", var.reports_owners))) == length(split(",", var.reports_owners)) &&
      alltrue([for id in split(",", var.reports_owners) : can(regex("^[1-9][0-9]{0,15}$", id))])
    ) : var.reports_owners == ""
    error_message = "Provide 1 to 100 distinct positive GitHub owner IDs of up to 16 digits when reports are provisioned, otherwise leave the list empty."
  }
}

variable "reports_repositories" {
  description = "Optional comma-separated GitHub owner ID/repository ID pairs for private reports."
  type        = string
  sensitive   = true
  default     = ""
  validation {
    condition = var.reports_repositories == "" || (
      var.reports_provisioned &&
      length(split(",", var.reports_repositories)) <= 100 &&
      alltrue([
        for pair in split(",", var.reports_repositories) :
        can(regex("^[1-9][0-9]{0,15}/[1-9][0-9]{0,15}$", pair)) &&
        !contains(split(",", var.reports_owners), split("/", pair)[0])
      ]) &&
      length(distinct([
        for pair in split(",", var.reports_repositories) : try(split("/", pair)[1], pair)
      ])) == length(split(",", var.reports_repositories))
    )
    error_message = "Leave the list empty unless reports are provisioned. Supply at most 100 owner ID/repository ID pairs with distinct repositories, no owner in reports_owners and positive IDs of at most 16 digits without leading zeros."
  }
}

variable "reports_gitlab" {
  description = "GitLab instance host to public OAuth application ID, for reports and sign-in."
  type        = map(string)
  default     = { "gitlab.com" = "12714f93ec9006ffbadf2cde2bc9456d2e3d7d506f36a6e3540b1af3c9f3d302" }
  nullable    = false
  validation {
    condition     = alltrue([for host, client in var.reports_gitlab : host != "github.com" && can(regex("^[a-z0-9.-]+(:[0-9]+)?$", host)) && can(regex("^[A-Za-z0-9_.-]{1,128}$", client))])
    error_message = "GitLab entries map an instance host to its OAuth application ID."
  }
}

variable "reports_circleci" {
  description = "Accept CircleCI job reports and serve them."
  type        = bool
  default     = true
  nullable    = false
}

variable "reports_buildkite" {
  description = "Accept Buildkite job reports and serve them."
  type        = bool
  default     = true
  nullable    = false
}

variable "reports_bitbucket" {
  description = "Accept Bitbucket Pipelines job reports and serve them."
  type        = bool
  default     = true
  nullable    = false
}

variable "reports_bitbucket_client_id" {
  description = "Bitbucket OAuth consumer key. Empty leaves sign-in with Bitbucket off. Setting it mounts stoop-reports-bitbucket-secret version 1."
  type        = string
  default     = "daA1ceJGnwqYmdYJ9cvnCTLbUhahaiuI"
  nullable    = false
  validation {
    condition     = var.reports_bitbucket_client_id == "" || can(regex("^[A-Za-z0-9_.-]{1,128}$", var.reports_bitbucket_client_id))
    error_message = "Supply the Bitbucket OAuth consumer key, or leave it empty."
  }
}

variable "reports_issuer" {
  description = "Issue Stoop identities for project tokens and stoop login. Setting it mounts stoop-reports-signing-key version 1."
  type        = bool
  default     = true
  nullable    = false
}

variable "reports_admission" {
  description = "allowlist publishes and serves only listed reports. open also admits any verified project, within daily ceilings. passes_deny applies to both."
  type        = string
  default     = "open"
  nullable    = false
  validation {
    condition     = contains(["allowlist", "open"], var.reports_admission)
    error_message = "Admission must be allowlist or open."
  }
}

variable "reports_projects" {
  description = "Tenant keys of the projects outside GitHub whose reports are listed, outside the open ceilings."
  type        = list(string)
  default = [
    "gitlab:gitlab.com:90899395",
    "gitlab:gitlab.com:90899400",
    "circleci:55dd8c25-dc83-4de6-bb9a-2a2cf2f549c5:8fc14b7d-7e84-486c-942d-3dbc5859b79f:github.com~jwaldrip~stoop-proof",
    "circleci:55dd8c25-dc83-4de6-bb9a-2a2cf2f549c5:9d1f5c97-984b-4209-ab43-a82ca530b621:github.com~jwaldrip~stoop-proof-private",
    "buildkite:01a2c575-6743-465c-94bb-04d6b89a7a84:01a2c5b5-48f3-4969-929c-b6a0d7bbf984",
    "buildkite:01a2c575-6743-465c-94bb-04d6b89a7a84:01a2c5b7-10db-4438-a2ed-a1e413a5cfab",
    "bitbucket:20aaab33-b295-45be-91e1-90d56a6b621d:82d3704e-3f6f-41e6-aa1b-18b19eae2d63",
    "bitbucket:20aaab33-b295-45be-91e1-90d56a6b621d:24120f83-d079-44a7-b96b-930d8a344edd",
  ]
  nullable = false
  validation {
    condition     = alltrue([for id in var.reports_projects : can(regex("^(gitlab:[a-z0-9.-]+(:[0-9]+)?:[1-9][0-9]{0,19}|(buildkite|bitbucket):[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|circleci:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:[a-z0-9.-]+(:[0-9]+)?(~[A-Za-z0-9_.-]+)+)$", id))])
    error_message = "Report projects must be GitLab, CircleCI, Buildkite or Bitbucket tenant identifiers."
  }
}

variable "passes_provisioned" {
  description = "The owner has provisioned and verified the passes bucket and runtime identity."
  type        = bool
  default     = false
}

variable "passes_enabled" {
  description = "Accept authenticated shared pass requests."
  type        = bool
  default     = false
}

variable "passes_repositories" {
  description = "The enabled plan and serving revision must match the approved repositories, all without upload quotas."
  type = map(object({
    quota_bytes = optional(number)
  }))
  default = {
    "1044537650" = {}
    "1059768518" = {}
    "1098704958" = {}
    "1100192477" = {}
    "1177403904" = {}
    "1184547912" = {}
    "1203344744" = {}
    "1205090572" = {}
    "1254061823" = {}
    "1255563392" = {}
    "1256629994" = {}
    "1264092232" = {}
    "1268478308" = {}
    "1272905058" = {}
    "1278135054" = {}
    "1301215327" = {}
    "1301215394" = {}
    "1302227774" = {}
    "1314515180" = {}
    "1316636189" = {}
    "1316834728" = {}
    "1322529003" = {}
    "1326204869" = {}
    "1330751402" = {}
    "1331735891" = {}
    "1336565393" = {}
    "1336596422" = {}
    "1347500111" = {}
    "1362169433" = {}
    "1374019569" = {}
    "1384376389" = {}
    "1385920304" = {}
    "1388127493" = {}
    "1408025489" = {}
    "1409674176" = {}
    "1420160816" = {}
    "1427644698" = {}
    "1446061616" = {}
    "1461001280" = {}
    "1461965814" = {}
    "1477116421" = {}
    "1477117594" = {}
    "1479398351" = {}
    "1479398443" = {}
    "1481549366" = {}
    "1483913266" = {}
    "1502220993" = {}
    "1503579584" = {}
    # Proof projects: stoop-proof and stoop-proof-private on each provider.
    "1517696711"                                                                                                                 = {}
    "1517696797"                                                                                                                 = {}
    "gitlab:gitlab.com:90899395"                                                                                                 = {}
    "gitlab:gitlab.com:90899400"                                                                                                 = {}
    "circleci:55dd8c25-dc83-4de6-bb9a-2a2cf2f549c5:8fc14b7d-7e84-486c-942d-3dbc5859b79f:github.com~jwaldrip~stoop-proof"         = {}
    "circleci:55dd8c25-dc83-4de6-bb9a-2a2cf2f549c5:9d1f5c97-984b-4209-ab43-a82ca530b621:github.com~jwaldrip~stoop-proof-private" = {}
    "buildkite:01a2c575-6743-465c-94bb-04d6b89a7a84:01a2c5b5-48f3-4969-929c-b6a0d7bbf984"                                        = {}
    "buildkite:01a2c575-6743-465c-94bb-04d6b89a7a84:01a2c5b7-10db-4438-a2ed-a1e413a5cfab"                                        = {}
  }
  validation {
    condition = length(var.passes_repositories) > 0 && alltrue([
      for id, repo in var.passes_repositories :
      can(regex("^([1-9][0-9]{0,19}|gitlab:[a-z0-9.-]+(:[0-9]+)?:[1-9][0-9]{0,19}|(buildkite|bitbucket):[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|circleci:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:[a-z0-9.-]+(:[0-9]+)?(~[A-Za-z0-9_.-]+)+)$", id)) && (repo.quota_bytes == null ? true : (
        repo.quota_bytes > 0 && repo.quota_bytes <= 9223372036854775807 &&
        floor(repo.quota_bytes) == repo.quota_bytes
      ))
    ])
    error_message = "Repositories must have tenant identifiers and positive, integral 64-bit byte quotas when set."
  }
}

variable "passes_session_accepted" {
  description = "Accept the https://passes.stoop.build job audience and serve /v1/session with pinned sources."
  type        = bool
  default     = true
  nullable    = false
}

variable "passes_open_quota_bytes" {
  description = "Upload bytes each unlisted project may reserve over ten UTC dates. The plan guard caps it at 10 GiB."
  type        = number
  default     = 1073741824
  nullable    = false
}

variable "passes_open_requests_per_second" {
  description = "Requests per second for each unlisted project, from 1 through 30."
  type        = number
  default     = 10
  nullable    = false
}

variable "passes_open_ceilings" {
  description = "Daily limits of unlisted projects; an unset field keeps the server's default, which the plan guard also caps at."
  type = object({
    daily_operations            = optional(number)
    daily_download_bytes        = optional(number)
    tenant_daily_operations     = optional(number)
    tenant_daily_download_bytes = optional(number)
    max_age_days                = optional(number)
  })
  default  = {}
  nullable = false
}

variable "passes_max_instances" {
  description = "Cloud Run instance cap for the pass service. The plan guard allows 1 through 3, and 1 while admission is open."
  type        = number
  default     = 1
  nullable    = false
}

variable "passes_key_release" {
  description = "Give public projects without their own key a key held by the service."
  type        = bool
  default     = true
  nullable    = false
}

variable "passes_key_release_providers" {
  description = "Providers whose public projects may be given a key."
  type        = list(string)
  default     = ["github", "gitlab", "circleci", "buildkite", "bitbucket"]
  nullable    = false
}

variable "passes_admission" {
  description = "allowlist admits the listed tenants. open also admits any verified project, within the open limits."
  type        = string
  default     = "open"
  nullable    = false
  validation {
    condition     = contains(["allowlist", "open"], var.passes_admission)
    error_message = "Admission must be allowlist or open."
  }
}

variable "passes_open_daily_bytes" {
  description = "Upload bytes all unlisted tenants share per UTC date, or 0 while admission is closed."
  type        = number
  default     = 5368709120
  nullable    = false
  validation {
    condition     = var.passes_open_daily_bytes >= 0 && floor(var.passes_open_daily_bytes) == var.passes_open_daily_bytes
    error_message = "The open daily byte ceiling must be a whole number of bytes."
  }
}

variable "passes_deny" {
  description = "Tenant keys refused even when listed."
  type        = list(string)
  default     = []
  nullable    = false
}

variable "passes_ci_issuers" {
  description = "Providers the hosted service accepts beside GitHub."
  type = object({
    gitlab    = optional(object({ issuer = optional(string), issuers = optional(list(string)) }))
    circleci  = optional(object({ org_id = optional(string) }))
    buildkite = optional(object({}))
    bitbucket = optional(object({}))
    stoop     = optional(object({ denied_keys = optional(list(string)) }))
  })
  default = {
    gitlab    = { issuers = ["https://gitlab.com"] }
    circleci  = {}
    buildkite = {}
    bitbucket = {}
    stoop     = {}
  }
  nullable = false
}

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

# Each hosted repository gets 50 GB across ten UTC dates. Both the plan and
# the serving revision must match the reviewed repository and quota map.
variable "passes_repositories" {
  type = map(object({
    quota_bytes = optional(number)
  }))
  default = {
    "1278135054" = { quota_bytes = 50000000000 }
    "1461965814" = { quota_bytes = 50000000000 } # jwaldrip/stoop
  }
  validation {
    condition = length(var.passes_repositories) > 0 && alltrue([
      for id, repo in var.passes_repositories :
      can(regex("^[1-9][0-9]{0,19}$", id)) && (repo.quota_bytes == null ? true : (
        repo.quota_bytes > 0 && repo.quota_bytes <= 9223372036854775807 &&
        floor(repo.quota_bytes) == repo.quota_bytes
      ))
    ])
    error_message = "Repositories must have numeric IDs and positive, integral 64-bit byte quotas."
  }
}

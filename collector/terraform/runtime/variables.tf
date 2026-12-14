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

variable "report_extra_admissions" {
  description = "Optional comma-separated repository ID and owner ID pairs admitted to report aggregate CI results."
  type        = string
  sensitive   = true
  nullable    = false
  default     = ""

  validation {
    condition = var.report_extra_admissions == "" ? true : (
      length(split(",", var.report_extra_admissions)) <= 3 &&
      alltrue([for pair in split(",", var.report_extra_admissions) : can(regex("^[1-9][0-9]{0,19}:[1-9][0-9]{0,19}$", pair))]) &&
      length(distinct(concat(["1461965814"], [for pair in split(",", var.report_extra_admissions) : split(":", pair)[0]]))) == 1 + length(split(",", var.report_extra_admissions))
    )
    error_message = "Extra admissions must contain at most three unique numeric repository ID and owner ID pairs."
  }
}

variable "project_number" {
  description = "Project number used to form the canonical passes service origin."
  type        = string
  default     = ""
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

# Add a repository here to allow it. Omit quota_bytes for the 1 GiB default,
# or set a positive byte limit for that repository.
variable "passes_repositories" {
  type = map(object({
    quota_bytes = optional(number)
  }))
  default = {
    "1278135054" = {}
    "1461965814" = {} # jwaldrip/stoop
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

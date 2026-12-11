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
  description = "Accept ordinary reports from stoop's own repository on main-branch pushes from the approved workflows; set false to return 410. Enabled by the reviewed change that made this default true; check-plan.py rejects enabling it on a created or replaced service."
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
  default     = false
}

variable "badge_reads_accepted" {
  description = "Accept uncached badge reads; set false to return 410."
  type        = bool
  nullable    = false
  default     = false
}

variable "auth_routes_accepted" {
  description = "Accept authenticated claim and delete requests; set false to return 410."
  type        = bool
  nullable    = false
  default     = false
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
    "1278135054" = {} # phoneware/monorepo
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

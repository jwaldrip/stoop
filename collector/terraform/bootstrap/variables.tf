variable "project_id" {
  description = "Dedicated Google Cloud project ID."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.project_id))
    error_message = "project_id must be a valid 6 to 30 character Google Cloud project ID."
  }
}

variable "deployer_email" {
  description = "Existing CI deployer service account email, used by the project IAM safety check."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]*@[a-z0-9][a-z0-9-]*\\.iam\\.gserviceaccount\\.com$", var.deployer_email))
    error_message = "deployer_email must be a service account email."
  }
}

resource "google_artifact_registry_repository" "collector" {
  project                = var.project_id
  location               = module.contract.region
  repository_id          = module.contract.artifact_repository
  format                 = "DOCKER"
  deletion_policy        = "PREVENT"
  cleanup_policy_dry_run = false

  docker_config {
    immutable_tags = false
  }

  cleanup_policies {
    id     = "keep-recent"
    action = "KEEP"

    most_recent_versions {
      keep_count = module.contract.registry_keep_count
    }
  }

  cleanup_policies {
    id     = "keep-protected"
    action = "KEEP"

    condition {
      tag_state    = "TAGGED"
      tag_prefixes = ["serving", "rollback", "candidate"]
    }
  }

  cleanup_policies {
    id     = "delete-untagged"
    action = "DELETE"

    condition {
      tag_state  = "UNTAGGED"
      older_than = module.contract.registry_untagged_age
    }
  }
}

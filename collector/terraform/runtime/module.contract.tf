module "contract" {
  source     = "../contract"
  project_id = var.project_id
}

module "passes" {
  count          = var.passes_provisioned ? 1 : 0
  source         = "../passes"
  project_id     = var.project_id
  project_number = var.project_number
  image          = var.image
  commit_sha     = var.commit_sha
  enabled        = var.passes_enabled
  repositories   = var.passes_repositories
}

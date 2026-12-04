provider "google" {
  project               = var.project_id
  region                = module.contract.region
  user_project_override = true
  billing_project       = var.project_id
}

provider "google-beta" {
  project               = var.project_id
  region                = module.contract.region
  user_project_override = true
  billing_project       = var.project_id
}

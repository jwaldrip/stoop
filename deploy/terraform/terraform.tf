terraform {
  required_version = ">= 1.9.0"

  backend "gcs" {
    bucket = "waldrip-net-terraform-state"
    prefix = "stoop"
  }

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 8.12.0"
    }
  }
}

terraform {
  required_version = ">= 1.11.0"

  backend "gcs" {}

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 8.12.0"
    }
    google-beta = {
      source  = "hashicorp/google-beta"
      version = "~> 8.12.0"
    }
    time = {
      source  = "hashicorp/time"
      version = "~> 0.14.0"
    }
  }
}

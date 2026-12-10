terraform {
  required_version = ">= 1.9.0"

  backend "gcs" {
    bucket = "stoop-build-dns-tfstate"
    prefix = "dns"
  }

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 8.12.0"
    }
  }
}

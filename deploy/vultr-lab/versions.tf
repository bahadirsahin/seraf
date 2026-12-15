terraform {
  required_version = ">= 1.8"

  required_providers {
    vultr = {
      source  = "vultr/vultr"
      version = "~> 2.34"
    }
  }
}

# The API key is read only from the VULTR_API_KEY environment variable.
provider "vultr" {}

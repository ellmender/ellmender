terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.0"
    }
  }
}

# A reusable module: the root module configures the provider (region, credentials, tags) and the
# backend. See ../../ellmender for an instance.

# An example instance of the AWS supervisor module, deployed to us-east-1, with its state in the S3
# bucket created by ../bootstrap. To host your own ellmender, copy this directory and change
# config.toml, the names and the backend.
#
#   ../../../../../scripts/build-lambda.sh
#   terraform init -backend-config=backend.hcl
#   terraform apply

terraform {
  required_version = ">= 1.10"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.36"
    }
  }
  # Partial configuration; backend.hcl (bucket, key, region, S3 lock file) is written by
  # ../bootstrap.
  backend "s3" {}
}

provider "aws" {
  region = "us-east-1"
  default_tags {
    tags = { application = "ellmender" }
  }
}

locals {
  config = file("${path.module}/config.toml")
}

module "supervisor" {
  source     = "../../../modules/supervisor-aws"
  name       = "ellmender"
  config     = local.config
  lambda_zip = "${path.module}/../../../../../target/lambda/supervisor.zip"
}

# Refuse to deploy a config with placeholders left in it.
resource "terraform_data" "config_complete" {
  lifecycle {
    precondition {
      condition     = !strcontains(local.config, "SET-ME") && !can(regex("(?m)^github_app_id\\s*=\\s*0\\b", local.config))
      error_message = "Set operator_login and github_app_id in config.toml."
    }
  }
}

output "public_url" {
  value = module.supervisor.public_url
}

output "webhook_url" {
  value = module.supervisor.webhook_url
}

output "put_secret_command" {
  value = module.supervisor.put_secret_command
}

output "key_document_command" {
  value = module.supervisor.key_document_command
}

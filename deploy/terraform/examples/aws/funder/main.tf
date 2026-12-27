# What a funder sets up in their AWS account, so that the ellmender can run worker VMs there (and use Amazon
# Bedrock, if wanted): an IAM role that trusts the ellmender. There is no key to hand over.
#
# The funding page shows the same setup, filled in for whoever is signed in (site/federation.js; keep the
# two in line). For Google Cloud, see ../../../ellmender-workspace.
#
#   terraform init && terraform apply     # after changing the locals; add a backend to keep the state elsewhere
#   terraform output funding_form         # what to enter at https://ellmender-http-844372224211.us-central1.run.app/fund/

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.36"
    }
  }
}

locals {
  # Where the worker VMs run. It needs a default VPC, and the ellmender must have published its image there.
  region = "us-east-1"
  # Who may submit grants that use this account. https://api.github.com/users/<login> has the id,
  # https://api.github.com/user/<id> the login.
  funder_github_ids = {
    octocat = 583231
  }
  # The ellmender's identity, a Google Cloud service account: `federation.aws` in
  # https://ellmender-http-844372224211.us-central1.run.app/v1/policy. AWS can only check its unique id.
  ellmender_service_account_id = "109296450201359200893"
  # Whether to also pay for the model, with Amazon Bedrock.
  bedrock = false
}

provider "aws" {
  region = local.region
}

# Both conditions of the trust are needed. "sub" is who asks (the ellmender), "oaud" (the audience of the
# token) on whose behalf: a grant submitted by one of the funders. Without it, anybody could spend your money.
resource "aws_iam_role" "this" {
  name = "ellmender-worker"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "accounts.google.com" }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = { StringEquals = {
        "accounts.google.com:sub"  = local.ellmender_service_account_id
        "accounts.google.com:oaud" = [for id in values(local.funder_github_ids) : "ellmender:v2:funder:${id}"]
      } }
    }]
  })
}

resource "aws_iam_role_policy" "this" {
  name = "ellmender"
  role = aws_iam_role.this.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [
        {
          Effect   = "Allow"
          Action   = ["ec2:RunInstances", "ec2:TerminateInstances", "ec2:CreateTags", "ec2:Describe*"]
          Resource = "*"
        },
        {
          # AWS creates this role by itself when an account first uses spot VMs.
          Effect    = "Allow"
          Action    = ["iam:CreateServiceLinkedRole"]
          Resource  = "*"
          Condition = { StringEquals = { "iam:AWSServiceName" = "spot.amazonaws.com" } }
        },
      ],
      local.bedrock ? [{
        Effect   = "Allow"
        Action   = ["bedrock:InvokeModel*", "bedrock-mantle:*"]
        Resource = "*"
      }] : [],
    )
  })
}

# Nothing in it is secret.
output "funding_form" {
  description = "What to enter on the funding page, by the labels of the form"
  value = {
    "Sign in with GitHub as (one of)" = keys(local.funder_github_ids)
    "Where do the worker VMs run?"    = "AWS"
    "Region"                          = local.region
    "Access"                          = "IAM role that trusts the ellmender"
    "Role ARN"                        = aws_iam_role.this.arn
  }
}

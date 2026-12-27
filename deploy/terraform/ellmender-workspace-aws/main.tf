# The AWS account that our own grants can run their worker VMs in, and pay for Amazon Bedrock with: what a
# funder sets up (../ellmender-workspace is the same for Google Cloud). The account also publishes the worker
# image (../worker-image-aws), which is independent of this.
#
# The variables, the role and its policy are the code that the funding page shows to @felixhuttmann.
#
#   terraform init && terraform apply
#
# The state is in this directory and is committed: declare nothing secret here.

terraform {
  required_version = ">= 1.10"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.36"
    }
  }
  backend "local" {
    path = "terraform.tfstate"
  }
}

provider "aws" {
  region              = "us-east-1"
  allowed_account_ids = ["471298118480"]
}

variable "funder_github_id" {
  description = "Numeric id of the GitHub user who may submit grants that use this account"
  type        = string
  default     = "39497806" # @felixhuttmann: https://api.github.com/user/39497806
}

variable "ellmender_service_account_id" {
  description = "Unique id of the ellmender's service account ellmender-federation@ellmender.iam.gserviceaccount.com (AWS cannot check its name)"
  type        = string
  default     = "109296450201359200893"
}

resource "aws_iam_role" "this" {
  name = "ellmender-worker"
  assume_role_policy = jsonencode({
    "Version" : "2012-10-17",
    "Statement" : [
      {
        "Effect" : "Allow",
        "Principal" : {
          "Federated" : "accounts.google.com"
        },
        "Action" : "sts:AssumeRoleWithWebIdentity",
        "Condition" : {
          "StringEquals" : {
            "accounts.google.com:sub" : "${var.ellmender_service_account_id}",
            "accounts.google.com:oaud" : "ellmender:v2:funder:${var.funder_github_id}"
          }
        }
      }
    ]
  })
}

resource "aws_iam_role_policy" "this" {
  name = "ellmender"
  role = aws_iam_role.this.id
  policy = jsonencode({
    "Version" : "2012-10-17",
    "Statement" : [
      {
        "Effect" : "Allow",
        "Action" : [
          "ec2:RunInstances",
          "ec2:TerminateInstances",
          "ec2:CreateTags",
          "ec2:Describe*"
        ],
        "Resource" : "*"
      },
      {
        "Effect" : "Allow",
        "Action" : [
          "bedrock:InvokeModel*",
          "bedrock-mantle:*"
        ],
        "Resource" : "*"
      }
    ]
  })
}

# AWS's own role for spot VMs, of which every account needs one. Created here, so that the ellmender does
# not need the permission to do it.
resource "aws_iam_service_linked_role" "spot" {
  aws_service_name = "spot.amazonaws.com"
}

# Enter this in the form.
output "role_arn" {
  value = aws_iam_role.this.arn
}

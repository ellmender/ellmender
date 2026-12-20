# Creates the S3 bucket that holds the Terraform state of the ellmender instances in this AWS
# account, and writes the backend configuration for ../instance.
#
# Its own state lives in this directory (terraform.tfstate, committed to the repository), which
# avoids the chicken-and-egg problem of a state bucket that would hold its own state. That state
# must never contain secrets: only declare non-secret resources here (no keys, passwords or
# secret values).
#
#   terraform init && terraform apply
#   git add terraform.tfstate ../instance/backend.hcl && git commit

terraform {
  required_version = ">= 1.10"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.36"
    }
    local = {
      source  = "hashicorp/local"
      version = ">= 2.5"
    }
  }
  backend "local" {
    path = "terraform.tfstate"
  }
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "name" {
  description = "Bucket name prefix."
  type        = string
  default     = "ellmender-tfstate"
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { application = "ellmender", component = "terraform-state" }
  }
}

data "aws_caller_identity" "current" {}

locals {
  # Account-regional namespace: the name is reserved for this account and region, so nobody else
  # can take it (and no global name collision can block a new instance).
  bucket = "${var.name}-${data.aws_caller_identity.current.account_id}-${var.region}-an"
}

resource "aws_s3_bucket" "state" {
  bucket           = local.bucket
  bucket_namespace = "account-regional"
}

resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "state" {
  bucket                  = aws_s3_bucket.state.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_policy" "state" {
  bucket = aws_s3_bucket.state.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "TLSOnly"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.state.arn, "${aws_s3_bucket.state.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.state]
}

resource "aws_s3_bucket_lifecycle_configuration" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    id     = "old-state-versions"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days = 90
    }
  }
  depends_on = [aws_s3_bucket_versioning.state]
}

# Partial backend configuration for the instance (terraform init -backend-config=backend.hcl).
resource "local_file" "instance_backend" {
  filename        = "${path.module}/../instance/backend.hcl"
  file_permission = "0644"
  content         = <<-EOT
    # Written by ../bootstrap. Commit it.
    bucket       = "${aws_s3_bucket.state.bucket}"
    key          = "ellmender/terraform.tfstate"
    region       = "${var.region}"
    encrypt      = true
    use_lockfile = true
  EOT
}

output "state_bucket" {
  value = aws_s3_bucket.state.bucket
}

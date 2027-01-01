# Publishes the AWS worker image: one public AMI per region, which funders' accounts boot. Use an AWS
# account for this alone. It runs no VMs and holds no secrets, and pays only for storing the image,
# well under $1 a month.
#
#   # Take the image from its GitHub release, or build it: the files are the same (deploy/measured-boot-runner/README.md).
#   # The disk goes to target/worker-image/<name>.vmdk, its description to images/<name>.json, e.g. measured-boot-runner-3.
#   terraform init && terraform apply                      # with credentials of the account (e.g. AWS_PROFILE)
#   ../../../scripts/test-aws-worker-image.sh <name> <worker URL>   # boots it once and checks what it measures
#   git add images terraform.tfstate                       # and commit
#   terraform output -raw supervisor_config                # goes into the supervisor's config.toml
#
# images/<name>.json describes a published image: its boot measurements, and the SHA-256 of the disk that was
# uploaded. The disk itself (target/worker-image/<name>.vmdk) is needed only for the first apply. A new
# version gets a new name; delete the file of the old one, and apply, once no supervisor uses it anymore.
#
# The state is in this directory and is committed, like that of ../examples/aws/bootstrap: declare nothing
# secret here.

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

variable "regions" {
  description = "Where funders can run workers. The image is imported into the first and copied to the others. Each region stores its own copy."
  type        = list(string)
  default     = ["us-east-1"]
}

locals {
  home   = var.regions[0]
  images = { for f in fileset(path.module, "images/*.json") : trimsuffix(basename(f), ".json") => jsondecode(file("${path.module}/${f}")) }
  # Every image in every region, as "<image>/<region>".
  amis = { for p in setproduct(keys(local.images), var.regions) : "${p[0]}/${p[1]}" => { image = p[0], region = p[1] } }
}

provider "aws" {
  region = local.home
  default_tags {
    tags = { application = "ellmender", component = "worker-image" }
  }
}

data "aws_caller_identity" "current" {}

# The disk images, on their way to becoming snapshots.
resource "aws_s3_bucket" "disks" {
  bucket_prefix = "ellmender-worker-image-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "disks" {
  bucket                  = aws_s3_bucket.disks.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_object" "disk" {
  for_each = local.images
  bucket   = aws_s3_bucket.disks.id
  key      = "${each.key}.vmdk"
  source   = "${path.module}/../../../target/worker-image/${each.key}.vmdk"
  # From the description, not from the file, which need not exist after the first apply.
  source_hash = each.value.disk_sha256
}

# What EC2 uses to read the disk images.
resource "aws_iam_role" "import" {
  name = "ellmender-worker-image-import"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "vmie.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = {
        "sts:ExternalId"    = "vmimport"
        "aws:SourceAccount" = data.aws_caller_identity.current.account_id
      } }
    }]
  })
}

resource "aws_iam_role_policy" "import" {
  name = "import"
  role = aws_iam_role.import.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:GetBucketLocation", "s3:GetObject", "s3:ListBucket"]
        Resource = [aws_s3_bucket.disks.arn, "${aws_s3_bucket.disks.arn}/*"]
      },
      {
        Effect   = "Allow"
        Action   = ["ec2:ModifySnapshotAttribute", "ec2:CopySnapshot", "ec2:RegisterImage", "ec2:Describe*"]
        Resource = "*"
      },
    ]
  })
}

resource "aws_ebs_snapshot_import" "home" {
  for_each    = local.images
  description = each.key
  role_name   = aws_iam_role.import.name
  disk_container {
    description = each.key
    format      = "VMDK"
    url         = "s3://${aws_s3_bucket.disks.id}/${aws_s3_object.disk[each.key].key}"
  }
  tags = { Name = each.key }
  timeouts {
    create = "90m"
  }
  lifecycle {
    # AWS replaces it with its own. Without this, the next apply would delete and import every published image again.
    ignore_changes = [description]
    postcondition {
      condition     = self.encrypted != true
      error_message = "The snapshot is encrypted, so its AMI cannot be public. Turn off \"EBS encryption by default\" in this account."
    }
  }
  depends_on = [aws_iam_role_policy.import]
}

resource "aws_ebs_snapshot_copy" "region" {
  for_each           = { for k, v in local.amis : k => v if v.region != local.home }
  region             = each.value.region
  source_region      = local.home
  source_snapshot_id = aws_ebs_snapshot_import.home[each.value.image].id
  description        = each.value.image
  tags               = { Name = each.value.image }
  timeouts {
    create = "60m"
  }
  lifecycle {
    postcondition {
      condition     = self.encrypted != true
      error_message = "The snapshot is encrypted, so its AMI cannot be public. Turn off \"EBS encryption by default\" in ${each.value.region}."
    }
  }
}

# NitroTPM and UEFI are properties of the AMI: whoever boots it gets both. No Secure Boot keys: PCR4 and
# PCR12 pin what booted (deploy/measured-boot-runner/README.md).
resource "aws_ami" "worker" {
  for_each            = local.amis
  region              = each.value.region
  name                = each.value.image
  description         = lookup(local.images[each.value.image], "description", "Ellmender worker. Contains no credentials. https://github.com/ellmender/ellmender")
  architecture        = "x86_64"
  virtualization_type = "hvm"
  boot_mode           = "uefi"
  tpm_support         = "v2.0"
  imds_support        = "v2.0"
  ena_support         = true
  root_device_name    = "/dev/xvda"
  ebs_block_device {
    device_name           = "/dev/xvda"
    snapshot_id           = each.value.region == local.home ? aws_ebs_snapshot_import.home[each.value.image].id : aws_ebs_snapshot_copy.region[each.key].id
    volume_type           = "gp3"
    delete_on_termination = true
  }
  tags = { Name = each.value.image }
  lifecycle {
    # AWS sets it for public images, two years ahead, and does not allow removing it.
    ignore_changes = [deprecation_time]
  }
}

# Accounts refuse public AMIs by default.
resource "aws_ec2_image_block_public_access" "region" {
  for_each = toset(var.regions)
  region   = each.value
  state    = "unblocked"
}

# Public: any AWS account can boot it. AWS may end the sharing of an AMI that nobody has launched for six months.
resource "aws_ami_launch_permission" "public" {
  for_each   = local.amis
  region     = each.value.region
  image_id   = aws_ami.worker[each.key].id
  group      = "all"
  depends_on = [aws_ec2_image_block_public_access.region]
}

output "amis" {
  description = "The AMI ids, by image and region"
  value       = { for image in keys(local.images) : image => { for r in var.regions : r => aws_ami.worker["${image}/${r}"].id } }
}

output "supervisor_config" {
  description = "For the supervisor's config.toml, one block per image. Only use the AMIs of one image, but accept the measurements of all images that jobs may still run on."
  value = join("\n", flatten([for image, about in local.images : [
    "# ${image}",
    "[worker.aws_amis]",
    [for r in var.regions : "\"${r}\" = \"${aws_ami.worker["${image}/${r}"].id}\""],
    "",
    "[aws_attestation]",
    "reference_measurements = [ { ${join(", ", [for pcr, value in about.pcrs : "\"${pcr}\" = \"${value}\""])} } ]",
    "",
  ]]))
}

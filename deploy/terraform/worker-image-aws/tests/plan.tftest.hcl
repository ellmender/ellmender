# terraform test: no account needed.
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/import" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::disks" }
  }
  mock_resource "aws_ebs_snapshot_import" {
    defaults = { encrypted = false }
  }
}

run "publishes_every_image_in_every_region" {
  command = apply
  variables {
    regions = ["us-east-1", "eu-central-1", "eu-west-1"]
  }
  assert {
    condition     = length(local.images) > 0 && length(aws_ami.worker) == 3 * length(local.images)
    error_message = "expected one AMI per image and region"
  }
  assert {
    condition     = alltrue([for a in aws_ami.worker : a.tpm_support == "v2.0" && a.boot_mode == "uefi"])
    error_message = "without NitroTPM, workers cannot attest"
  }
  assert {
    condition     = length(aws_ebs_snapshot_copy.region) == 2 * length(local.images)
    error_message = "the home region needs no copy"
  }
  assert {
    condition     = alltrue([for i in local.images : join(",", keys(i.pcrs)) == "12,13,4" && strcontains(output.supervisor_config, i.pcrs["4"])])
    error_message = "the measurements must reach the supervisor's configuration"
  }
}

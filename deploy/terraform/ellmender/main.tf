# The ellmender main instance on Google Cloud (project `ellmender`). Its Terraform state lives in
# the existing bucket `terraform-state-ellmender` of the same project.
#
# First deployment:
#   terraform init
#   terraform apply -target=google_artifact_registry_repository.images -target=module.supervisor.google_secret_manager_secret.secrets
#   ../../../scripts/build-image.sh "$(terraform output -raw image_repository)/supervisor:$(git rev-parse --short HEAD)"
#   (put the printed digest into local.image_digest below)
#   terraform output -raw add_secrets_command | sh   # from a directory holding the three secret files
#   terraform apply
#
# Afterwards: build a new image, update the digest, terraform apply.

terraform {
  required_version = ">= 1.6"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 6.20"
    }
  }
  backend "gcs" {
    bucket = "terraform-state-ellmender"
    prefix = "ellmender"
  }
}

locals {
  project_id = "ellmender"
  region     = "us-central1"
  config     = file("${path.module}/config.toml")
  # The supervisor image digest (scripts/build-image.sh prints it).
  image_digest = "sha256:014ef0d213d33bd3a277815142deeeefcf66b396e09aa8c55702f098910d4d63"
}

provider "google" {
  project = local.project_id
  region  = local.region
  # Bill API calls to this project, not to the home project of the deploying service account.
  user_project_override = true
  billing_project       = local.project_id
  default_labels = {
    application = "ellmender"
  }
}

resource "google_project_service" "apis" {
  for_each           = toset(["cloudresourcemanager.googleapis.com", "artifactregistry.googleapis.com", "cloudbuild.googleapis.com", "iamcredentials.googleapis.com"])
  service            = each.value
  disable_on_destroy = false
}

resource "google_artifact_registry_repository" "images" {
  repository_id = "ellmender"
  location      = local.region
  format        = "DOCKER"
  cleanup_policies {
    id     = "keep-recent"
    action = "KEEP"
    most_recent_versions {
      keep_count = 10
    }
  }
  depends_on = [google_project_service.apis]
}

locals {
  image_repository = "${local.region}-docker.pkg.dev/${local.project_id}/${google_artifact_registry_repository.images.repository_id}"
}

module "supervisor" {
  source     = "../modules/supervisor-gcp"
  project_id = local.project_id
  region     = local.region
  name       = "ellmender"
  image      = "${local.image_repository}/supervisor@${local.image_digest}"
  config     = local.config
  # Python releases (docs/OPERATOR_GUIDE.md, 3a). The pypi.org token has no version yet: add one,
  # then remove pypi_token_ready. TestPyPI stays available next to it.
  pypi_token_secret     = "ellmender-pypi-token"
  pypi_token_ready      = false
  testpypi_token_secret = "ellmender-pypi-test"
  # The npm access token (docs/OPERATOR_GUIDE.md, 3b). It has no version yet: add one, then remove
  # npm_token_ready.
  npm_token_secret = "ellmender-npm-token"
  npm_token_ready  = false
  # One container at a time per service, to keep costs at a minimum.
  http_max_instances  = 1
  tasks_max_instances = 1
  depends_on          = [google_project_service.apis]
}

# The TestPyPI token was "pypi_token" until both indexes could be used. Without these moves,
# Terraform would delete the secret and its value.
moved {
  from = module.supervisor.google_secret_manager_secret.secrets["pypi_token"]
  to   = module.supervisor.google_secret_manager_secret.secrets["testpypi_token"]
}

moved {
  from = module.supervisor.google_secret_manager_secret_iam_member.access["pypi_token|http"]
  to   = module.supervisor.google_secret_manager_secret_iam_member.access["testpypi_token|http"]
}

moved {
  from = module.supervisor.google_secret_manager_secret_iam_member.access["pypi_token|tasks"]
  to   = module.supervisor.google_secret_manager_secret_iam_member.access["testpypi_token|tasks"]
}

# Refuse to deploy with placeholders left in.
resource "terraform_data" "config_complete" {
  lifecycle {
    precondition {
      condition     = !strcontains(local.config, "SET-ME") && !can(regex("(?m)^github_app_id\\s*=\\s*0\\b", local.config)) && !strcontains(local.image_digest, "SET-ME")
      error_message = "Set operator_login and github_app_id in config.toml, and image_digest in main.tf."
    }
  }
}

output "public_url" {
  value = module.supervisor.public_url
}

output "webhook_url" {
  value = module.supervisor.webhook_url
}

output "image_repository" {
  value = local.image_repository
}

output "add_secrets_command" {
  value = module.supervisor.add_secrets_command
}

output "key_document_command" {
  value = module.supervisor.key_document_command
}

output "github_app_kms_key" {
  value = module.supervisor.github_app_kms_key
}

output "import_github_app_key_command" {
  value = module.supervisor.import_github_app_key_command
}

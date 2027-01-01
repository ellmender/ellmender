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
  image_digest = "sha256:765d6f64d092cb570c4fe45854587b8bce82b704174e779b7d25474d12b4858e"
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
  for_each           = toset(["cloudresourcemanager.googleapis.com", "artifactregistry.googleapis.com", "cloudbuild.googleapis.com", "compute.googleapis.com"])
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

# The worker image, which funders' projects boot (`worker.gcp_image` in config.toml). It was copied from
# our own funder project, whose original is deleted: `source_image` only records that, and this is the only copy.
# No VMs run in this project.
resource "google_compute_image" "worker" {
  name              = "ellmender-codex-worker-prototype-v8"
  description       = "Ellmender worker (deploy/worker-image). Contains no credentials."
  source_image      = "projects/ellmender-workspace/global/images/ellmender-codex-worker-prototype-v8"
  storage_locations = ["us"]
  guest_os_features {
    type = "UEFI_COMPATIBLE"
  }
  # The public certificate of the key that signed the image's kernel. Secure Boot accepts nothing else.
  shielded_instance_initial_state {
    dbs {
      content   = filebase64("${path.module}/worker-secure-boot.der")
      file_type = "X509"
    }
  }
  lifecycle {
    # Running jobs and all funders depend on it. For a new version, add a second image.
    prevent_destroy = true
    # Google returns the certificate in another base64 alphabet, which would look like a change.
    ignore_changes = [shielded_instance_initial_state]
  }
  depends_on = [google_project_service.apis]
}

# Version 9 measures the worker program before it starts it. Copied from our funder project, like version 8.
resource "google_compute_image" "worker_v9" {
  name              = "ellmender-worker-v9"
  description       = "Ellmender worker (deploy/worker-image). Contains no credentials."
  source_image      = "projects/ellmender-workspace/global/images/ellmender-worker-v9"
  storage_locations = ["us"]
  guest_os_features {
    type = "UEFI_COMPATIBLE"
  }
  shielded_instance_initial_state {
    dbs {
      content   = filebase64("${path.module}/ellmender-worker-v9.der")
      file_type = "X509"
    }
  }
  lifecycle {
    prevent_destroy = true
    # See above. The source may be deleted.
    ignore_changes = [shielded_instance_initial_state]
  }
  depends_on = [google_project_service.apis]
}

# General purpose: runs any script, after measuring it (deploy/measured-boot-runner). Copied from our funder project, like
# the ones above.
resource "google_compute_image" "measured_boot_runner_2" {
  name              = "measured-boot-runner-2"
  description       = "Runs the script in the metadata attribute measured-boot-script, after measuring it into PCR 8 of the vTPM. General purpose, no credentials. https://github.com/ellmender/ellmender/tree/master/deploy/measured-boot-runner"
  source_image      = "projects/ellmender-workspace/global/images/measured-boot-runner-2"
  storage_locations = ["us"]
  guest_os_features {
    type = "UEFI_COMPATIBLE"
  }
  shielded_instance_initial_state {
    dbs {
      content   = filebase64("${path.module}/measured-boot-runner-2.der")
      file_type = "X509"
    }
  }
  lifecycle {
    prevent_destroy = true
    # See above. The source may be deleted.
    ignore_changes = [shielded_instance_initial_state]
  }
  depends_on = [google_project_service.apis]
}

# Built by GitHub, with build provenance: the release measured-boot-runner-3.
resource "google_compute_image" "measured_boot_runner_3" {
  name              = "measured-boot-runner-3"
  description       = google_compute_image.measured_boot_runner_2.description
  source_image      = "projects/ellmender-workspace/global/images/measured-boot-runner-3"
  storage_locations = ["us"]
  guest_os_features {
    type = "UEFI_COMPATIBLE"
  }
  shielded_instance_initial_state {
    dbs {
      content   = filebase64("${path.module}/measured-boot-runner-3.der")
      file_type = "X509"
    }
  }
  lifecycle {
    prevent_destroy = true
    # See above. The source may be deleted.
    ignore_changes = [shielded_instance_initial_state]
  }
  depends_on = [google_project_service.apis]
}

resource "google_compute_image_iam_member" "measured_boot_runner_3_public" {
  image  = google_compute_image.measured_boot_runner_3.name
  role   = "roles/compute.imageUser"
  member = "allAuthenticatedUsers"
}

resource "google_compute_image_iam_member" "measured_boot_runner_2_public" {
  image  = google_compute_image.measured_boot_runner_2.name
  role   = "roles/compute.imageUser"
  member = "allAuthenticatedUsers"
}

resource "google_compute_image_iam_member" "worker_v9_public" {
  image  = google_compute_image.worker_v9.name
  role   = "roles/compute.imageUser"
  member = "allAuthenticatedUsers"
}

# Public: anyone with a Google account can boot it in their own project. We pay only for storing it.
resource "google_compute_image_iam_member" "worker_public" {
  image  = google_compute_image.worker.name
  role   = "roles/compute.imageUser"
  member = "allAuthenticatedUsers"
}

module "supervisor" {
  source     = "../modules/supervisor-gcp"
  project_id = local.project_id
  region     = local.region
  name       = "ellmender"
  image      = "${local.image_repository}/supervisor@${local.image_digest}"
  config     = local.config
  # Python releases (docs/OPERATOR_GUIDE.md, 3a), to pypi.org and TestPyPI.
  pypi_token_secret     = "ellmender-pypi"
  testpypi_token_secret = "ellmender-pypi-test"
  # The npm access token (docs/OPERATOR_GUIDE.md, 3b).
  npm_token_secret = "ellmender-npm-token"
  # The OAuth app that funders sign in with (docs/OPERATOR_GUIDE.md, 1).
  oauth_client_secret = "ellmender-oauth-client-secret"
  # One container at a time per service, to keep costs at a minimum.
  http_max_instances  = 1
  tasks_max_instances = 1
  depends_on          = [google_project_service.apis, google_compute_image_iam_member.worker_public, google_compute_image_iam_member.worker_v9_public, google_compute_image_iam_member.measured_boot_runner_3_public]
}

# The secret with the pypi.org token was created by hand.
import {
  to = module.supervisor.google_secret_manager_secret.secrets["pypi_org_token"]
  id = "projects/ellmender/secrets/ellmender-pypi"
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

# The Google Cloud project that our own grants run their worker VMs in (project `ellmender-workspace`):
# what a funder sets up, as opposed to the ellmender itself (../ellmender). The supervisor gets access
# through workload identity federation, so there is no key.
#
# Also an example for other funders: change the locals and the backend. The funding page shows the same
# setup, filled in for whoever is signed in (site/federation.js; keep the two in line).
#
#   terraform init && terraform apply
#   terraform output funding_form   # what to enter at https://ellmender-http-844372224211.us-central1.run.app/fund/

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
    prefix = "ellmender-workspace"
  }
}

locals {
  # A dedicated project with billing enabled and its default network in place.
  project_id = "ellmender-workspace"
  # Where the worker VMs run. Only passed on to the form: nothing here is regional.
  region = "us-central1"
  # Who may submit grants that use this project, at most 10. https://api.github.com/users/<login> has the id,
  # https://api.github.com/user/<id> the login.
  funder_github_ids = {
    felixhuttmann = 39497806
  }
  # The ellmender's identity: `federation.gcp` in https://ellmender-http-844372224211.us-central1.run.app/v1/policy
  ellmender_issuer   = "https://accounts.google.com"
  ellmender_identity = "ellmender-federation@ellmender.iam.gserviceaccount.com"
  roles = [
    "roles/compute.instanceAdmin.v1", # create and delete the worker VMs
    "roles/storage.admin",            # the bucket for watching jobs live
    # To also pay for the model with Vertex AI, add "roles/aiplatform.user" here and aiplatform.googleapis.com below.
  ]
}

provider "google" {
  project = local.project_id
  # Bill API calls to this project, not to the home project of the deploying service account.
  user_project_override = true
  billing_project       = local.project_id
}

resource "google_project_service" "this" {
  for_each = toset([
    "cloudresourcemanager.googleapis.com",
    "compute.googleapis.com",
    "iam.googleapis.com",
    "iamcredentials.googleapis.com",
    "sts.googleapis.com",
  ])
  service            = each.value
  disable_on_destroy = false
}

resource "google_iam_workload_identity_pool" "this" {
  workload_identity_pool_id = "ellmender"
  depends_on                = [google_project_service.this]
}

# Both conditions of the trust are needed. The email is who asks (the ellmender), the audience on whose
# behalf (a grant submitted by one of the funders). Without the audience, anybody could spend our money.
resource "google_iam_workload_identity_pool_provider" "this" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.this.workload_identity_pool_id
  workload_identity_pool_provider_id = "supervisor"
  attribute_mapping                  = { "google.subject" = "assertion.email" }
  attribute_condition                = "assertion.email == '${local.ellmender_identity}'"
  oidc {
    issuer_uri        = local.ellmender_issuer
    allowed_audiences = [for id in values(local.funder_github_ids) : "ellmender:v2:funder:${id}"]
  }
}

resource "google_service_account" "this" {
  account_id   = "ellmender-worker"
  display_name = "Used by the ellmender to run worker VMs"
  depends_on   = [google_project_service.this]
}

resource "google_service_account_iam_member" "this" {
  service_account_id = google_service_account.this.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principal://iam.googleapis.com/${google_iam_workload_identity_pool.this.name}/subject/${local.ellmender_identity}"
}

resource "google_project_iam_member" "this" {
  for_each   = toset(local.roles)
  project    = local.project_id
  role       = each.value
  member     = google_service_account.this.member
  depends_on = [google_project_service.this]
}

# Nothing in it is secret. After the first apply, allow about two minutes for the permissions to take effect.
output "funding_form" {
  description = "What to enter on the funding page, by the labels of the form"
  value = {
    "Sign in with GitHub as (one of)" = keys(local.funder_github_ids)
    "Where do the worker VMs run?"    = "Google Cloud"
    "Region for the worker VMs"       = local.region
    "Access"                          = "Workload identity federation"
    "Workload identity pool provider" = google_iam_workload_identity_pool_provider.this.name
    "Service account"                 = google_service_account.this.email
  }
}

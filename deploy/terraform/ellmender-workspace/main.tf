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
  # Who may submit grants that use this project: numeric GitHub ids (https://api.github.com/users/<login>), at most 10.
  funder_github_ids = {
    felixhuttmann = 39497806
  }
  # The supervisor's identity: `federation.gcp` in https://ellmender-http-844372224211.us-central1.run.app/v1/policy
  supervisor_issuer  = "https://accounts.google.com"
  supervisor_subject = "109296450201359200893"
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

resource "google_project_service" "apis" {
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

resource "google_iam_workload_identity_pool" "ellmender" {
  workload_identity_pool_id = "ellmender"
  depends_on                = [google_project_service.apis]
}

# Both conditions of the trust are needed. The subject is who asks (the ellmender), the audience on whose
# behalf (a grant submitted by one of the funders). Without the audience, anybody could spend our money.
resource "google_iam_workload_identity_pool_provider" "supervisor" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.ellmender.workload_identity_pool_id
  workload_identity_pool_provider_id = "supervisor"
  attribute_mapping                  = { "google.subject" = "assertion.sub" }
  attribute_condition                = "assertion.sub == \"${local.supervisor_subject}\""
  oidc {
    issuer_uri        = local.supervisor_issuer
    allowed_audiences = [for id in values(local.funder_github_ids) : "ellmender:v2:funder:${id}"]
  }
}

resource "google_service_account" "worker" {
  account_id   = "ellmender-worker"
  display_name = "Used by the ellmender to run worker VMs"
  depends_on   = [google_project_service.apis]
}

resource "google_service_account_iam_member" "supervisor" {
  service_account_id = google_service_account.worker.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principal://iam.googleapis.com/${google_iam_workload_identity_pool.ellmender.name}/subject/${local.supervisor_subject}"
}

resource "google_project_iam_member" "worker" {
  for_each   = toset(local.roles)
  project    = local.project_id
  role       = each.value
  member     = google_service_account.worker.member
  depends_on = [google_project_service.apis]
}

# Nothing in it is secret. After the first apply, allow about two minutes for the permissions to take effect.
output "funding_form" {
  description = "What to enter on the funding page, by the labels of the form"
  value = {
    "Sign in with GitHub as (one of)" = keys(local.funder_github_ids)
    "Where do the worker VMs run?"    = "Google Cloud"
    "Region for the worker VMs"       = local.region
    "Access"                          = "Workload identity federation"
    "Workload identity pool provider" = google_iam_workload_identity_pool_provider.supervisor.name
    "Service account"                 = google_service_account.worker.email
  }
}

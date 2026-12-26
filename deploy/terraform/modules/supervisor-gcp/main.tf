# The ellmender supervisor on Google Cloud:
#
# * Cloud Run service `<name>-http` (public): webhooks, the grant API, the worker API.
# * Cloud Run service `<name>-tasks` (private, Cloud Run IAM): background tasks, POST /task.
# * Cloud Tasks queue: the http service enqueues tasks for the tasks service.
# * Cloud Scheduler: {"kind":"tick"} to the tasks service every minute.
# * Cloud Storage bucket: the state store (grants, encrypted job records, locks, counters).
# * Secret Manager: the three secrets (values added out of band), the secret of the OAuth app that
#   funders sign in with, the optional PyPI, TestPyPI and npm tokens, and the configuration, mounted into the containers as files.
#
# The public URL is Cloud Run's deterministic service URL, so the configuration can contain it
# without a dependency cycle.

terraform {
  required_version = ">= 1.6"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 6.20"
    }
  }
}

data "google_project" "this" {
  project_id = var.project_id
}

locals {
  http_name  = "${var.name}-http"
  tasks_name = "${var.name}-tasks"
  public_url = "https://${local.http_name}-${data.google_project.this.number}.${var.region}.run.app"
  tasks_url  = "https://${local.tasks_name}-${data.google_project.this.number}.${var.region}.run.app"

  # Where the secrets appear in the containers (one directory per Secret Manager secret).
  base_secret_files = {
    github_app_key = { secret = "${var.name}-github-app-key", dir = "/secrets/github-app", file = "key.pem" }
    webhook_secret = { secret = "${var.name}-webhook-secret", dir = "/secrets/webhook", file = "secret" }
    envelope_key   = { secret = "${var.name}-envelope-key", dir = "/secrets/envelope", file = "key" }
  }
  # The PyPI token, only when var.pypi_token_secret names a secret. Its key is not "pypi_token":
  # that was the TestPyPI token's, and an instance that moves it cannot reuse the address at once.
  pypi_files = var.pypi_token_secret == null ? {} : {
    pypi_org_token = { secret = var.pypi_token_secret, dir = "/secrets/pypi", file = "token" }
  }
  # Likewise the TestPyPI token.
  testpypi_files = var.testpypi_token_secret == null ? {} : {
    testpypi_token = { secret = var.testpypi_token_secret, dir = "/secrets/testpypi", file = "token" }
  }
  # Likewise the npm token.
  npm_files = var.npm_token_secret == null ? {} : {
    npm_token = { secret = var.npm_token_secret, dir = "/secrets/npm", file = "token" }
  }
  # Likewise the client secret of the OAuth app.
  oauth_files = var.oauth_client_secret == null ? {} : {
    oauth_client_secret = { secret = var.oauth_client_secret, dir = "/secrets/oauth", file = "secret" }
  }
  secret_files = merge(local.base_secret_files, local.pypi_files, local.testpypi_files, local.npm_files, local.oauth_files)
  # Cloud Run cannot mount a secret that has no version yet.
  mounted_files = merge(
    local.base_secret_files,
    var.pypi_token_ready ? local.pypi_files : {},
    local.testpypi_files,
    var.npm_token_ready ? local.npm_files : {},
    var.oauth_client_secret_ready ? local.oauth_files : {},
  )

  config = join("\n", [
    "public_url = \"${local.public_url}\"",
    "github_app_key_file = \"${local.secret_files.github_app_key.dir}/${local.secret_files.github_app_key.file}\"",
    "github_webhook_secret_file = \"${local.secret_files.webhook_secret.dir}/${local.secret_files.webhook_secret.file}\"",
    "envelope_key_file = \"${local.secret_files.envelope_key.dir}/${local.secret_files.envelope_key.file}\"",
    !contains(keys(local.mounted_files), "pypi_org_token") ? "" : "pypi_token_file = \"${local.pypi_files.pypi_org_token.dir}/${local.pypi_files.pypi_org_token.file}\"",
    var.testpypi_token_secret == null ? "" : "testpypi_token_file = \"${local.testpypi_files.testpypi_token.dir}/${local.testpypi_files.testpypi_token.file}\"",
    !contains(keys(local.mounted_files), "npm_token") ? "" : "npm_token_file = \"${local.npm_files.npm_token.dir}/${local.npm_files.npm_token.file}\"",
    !contains(keys(local.mounted_files), "oauth_client_secret") ? "" : "github_oauth_client_secret_file = \"${local.oauth_files.oauth_client_secret.dir}/${local.oauth_files.oauth_client_secret.file}\"",
    var.config,
  ])
}

resource "google_project_service" "apis" {
  for_each           = toset(["run.googleapis.com", "cloudtasks.googleapis.com", "cloudscheduler.googleapis.com", "secretmanager.googleapis.com", "storage.googleapis.com", "iam.googleapis.com", "iamcredentials.googleapis.com", "cloudkms.googleapis.com"])
  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

# --- Identities -------------------------------------------------------------------------------

resource "google_service_account" "http" {
  project      = var.project_id
  account_id   = local.http_name
  display_name = "ellmender supervisor (public service)"
  depends_on   = [google_project_service.apis]
}

resource "google_service_account" "tasks" {
  project      = var.project_id
  account_id   = local.tasks_name
  display_name = "ellmender supervisor (tasks service)"
  depends_on   = [google_project_service.apis]
}

# The identity Cloud Tasks and Cloud Scheduler call the tasks service with.
resource "google_service_account" "invoker" {
  project      = var.project_id
  account_id   = "${var.name}-invoker"
  display_name = "ellmender tasks invoker"
  depends_on   = [google_project_service.apis]
}

# The identity that funders' clouds trust (crates/supervisor/src/federation.rs). It has no access
# to anything here; the services only mint ID tokens for it. Funders' trust policies name its
# unique id (AWS) or its email (Google Cloud), so replacing it cuts off funders.
resource "google_service_account" "federation" {
  project      = var.project_id
  account_id   = "${var.name}-federation"
  display_name = "ellmender, as seen by funders' clouds"
  depends_on   = [google_project_service.apis]
  lifecycle {
    prevent_destroy = true
  }
}

resource "google_service_account_iam_member" "federation_tokens" {
  for_each           = local.runtime_members
  service_account_id = google_service_account.federation.name
  role               = "roles/iam.serviceAccountOpenIdTokenCreator"
  member             = each.value
}

locals {
  # Keyed by static names: for_each keys must be known at plan time, the emails are not.
  runtime_members = {
    http  = "serviceAccount:${google_service_account.http.email}"
    tasks = "serviceAccount:${google_service_account.tasks.email}"
  }
}

# --- State ------------------------------------------------------------------------------------

resource "google_storage_bucket" "state" {
  project                     = var.project_id
  name                        = "${var.project_id}-${var.name}-state"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false
  # Grants live at most 90 days, everything else is shorter-lived or rewritten.
  lifecycle_rule {
    condition {
      age = 120
    }
    action {
      type = "Delete"
    }
  }
  depends_on = [google_project_service.apis]
}

resource "google_storage_bucket_iam_member" "state" {
  for_each = local.runtime_members
  bucket   = google_storage_bucket.state.name
  role     = "roles/storage.objectUser"
  member   = each.value
}

# --- Secrets and configuration ----------------------------------------------------------------

resource "google_secret_manager_secret" "secrets" {
  for_each  = local.secret_files
  project   = var.project_id
  secret_id = each.value.secret
  replication {
    auto {}
  }
  depends_on = [google_project_service.apis]
}

resource "google_secret_manager_secret" "config" {
  project   = var.project_id
  secret_id = "${var.name}-config"
  replication {
    auto {}
  }
  depends_on = [google_project_service.apis]
}

# Not secret, but mounted the same way. Its value is in the Terraform state (no secrets in it).
resource "google_secret_manager_secret_version" "config" {
  secret      = google_secret_manager_secret.config.id
  secret_data = local.config

  lifecycle {
    create_before_destroy = true
  }
}

resource "google_secret_manager_secret_iam_member" "access" {
  for_each = {
    for pair in setproduct(concat(keys(local.secret_files), ["config"]), keys(local.runtime_members)) :
    "${pair[0]}|${pair[1]}" => { secret = pair[0], member = local.runtime_members[pair[1]] }
  }
  project   = var.project_id
  secret_id = each.value.secret == "config" ? google_secret_manager_secret.config.secret_id : google_secret_manager_secret.secrets[each.value.secret].secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = each.value.member
}

# --- GitHub App key (Cloud KMS) -------------------------------------------------------------
#
# GitHub generates App keys itself, so the key is imported: generate one in the App's settings
# and run the import_github_app_key_command output. The services may only sign with it.
# Key rings cannot be deleted; destroying the key only schedules its versions for destruction.

resource "google_kms_key_ring" "this" {
  project    = var.project_id
  name       = var.name
  location   = var.region
  depends_on = [google_project_service.apis]
}

resource "google_kms_crypto_key" "github_app" {
  name                          = "github-app"
  key_ring                      = google_kms_key_ring.this.id
  purpose                       = "ASYMMETRIC_SIGN"
  import_only                   = true
  skip_initial_version_creation = true
  version_template {
    algorithm        = "RSA_SIGN_PKCS1_2048_SHA256" # RS256, as GitHub App JWTs require
    protection_level = "SOFTWARE"
  }
}

resource "google_kms_crypto_key_iam_member" "github_app_signer" {
  for_each      = local.runtime_members
  crypto_key_id = google_kms_crypto_key.github_app.id
  role          = "roles/cloudkms.signer"
  member        = each.value
}

# --- Tasks ------------------------------------------------------------------------------------

resource "google_cloud_tasks_queue" "tasks" {
  project  = var.project_id
  name     = local.tasks_name
  location = var.region
  retry_config {
    # Together with MAX_ATTEMPTS in crates/supervisor/src/tasks.rs.
    max_attempts = 3
    min_backoff  = "10s"
    max_backoff  = "60s"
  }
  rate_limits {
    max_dispatches_per_second = 5
    # One request per tasks instance: more concurrent dispatches would be refused, which
    # counts as an attempt.
    max_concurrent_dispatches = var.tasks_max_instances
  }
  depends_on = [google_project_service.apis]
}

resource "google_cloud_tasks_queue_iam_member" "enqueue" {
  project  = var.project_id
  location = var.region
  name     = google_cloud_tasks_queue.tasks.name
  role     = "roles/cloudtasks.enqueuer"
  member   = "serviceAccount:${google_service_account.http.email}"
}

# Tasks run with the invoker's OIDC identity; the services that enqueue must be allowed to act
# as it. (The tasks service enqueues follow-up tasks too, e.g. resuming a job.)
resource "google_service_account_iam_member" "act_as_invoker" {
  for_each           = local.runtime_members
  service_account_id = google_service_account.invoker.name
  role               = "roles/iam.serviceAccountUser"
  member             = each.value
}

resource "google_cloud_tasks_queue_iam_member" "enqueue_tasks" {
  project  = var.project_id
  location = var.region
  name     = google_cloud_tasks_queue.tasks.name
  role     = "roles/cloudtasks.enqueuer"
  member   = "serviceAccount:${google_service_account.tasks.email}"
}

# --- Services ---------------------------------------------------------------------------------

locals {
  common_env = {
    ELLMENDER_STATE_BUCKET          = google_storage_bucket.state.name
    ELLMENDER_TASKS_QUEUE           = google_cloud_tasks_queue.tasks.id
    ELLMENDER_TASKS_URL             = local.tasks_url
    ELLMENDER_TASKS_SERVICE_ACCOUNT = google_service_account.invoker.email
    ELLMENDER_TRUSTED_PROXY_HOPS    = "1"
    RUST_LOG                        = "info"
    # The identity towards funders' clouds.
    ELLMENDER_FEDERATION_SERVICE_ACCOUNT = google_service_account.federation.email
    ELLMENDER_FEDERATION_SUBJECT         = google_service_account.federation.unique_id
    # Configuration and secrets are read at startup: a change rolls out a new revision.
    ELLMENDER_CONFIG_SHA256 = sha256(local.config)
    ELLMENDER_SECRETS_REV   = var.secrets_revision
  }
}

resource "google_cloud_run_v2_service" "http" {
  project              = var.project_id
  name                 = local.http_name
  location             = var.region
  ingress              = "INGRESS_TRAFFIC_ALL"
  invoker_iam_disabled = true # public: GitHub webhooks, the funding page, workers
  deletion_protection  = false

  template {
    service_account                  = google_service_account.http.email
    timeout                          = "120s"
    max_instance_request_concurrency = 1
    execution_environment            = "EXECUTION_ENVIRONMENT_GEN1" # allows less than 512 MiB
    scaling {
      min_instance_count = 0
      max_instance_count = var.http_max_instances
    }
    containers {
      image = var.image
      dynamic "env" {
        for_each = merge(local.common_env, { ELLMENDER_ROLE = "http" })
        content {
          name  = env.key
          value = env.value
        }
      }
      resources {
        limits            = { cpu = var.cpu, memory = var.memory }
        cpu_idle          = true # CPU (and billing) only while a request is served
        startup_cpu_boost = false
      }
      dynamic "volume_mounts" {
        for_each = merge(local.mounted_files, { config = { dir = "/etc/ellmender" } })
        content {
          name       = volume_mounts.key
          mount_path = volume_mounts.value.dir
        }
      }
    }
    dynamic "volumes" {
      for_each = local.mounted_files
      content {
        name = volumes.key
        secret {
          secret = google_secret_manager_secret.secrets[volumes.key].secret_id
          items {
            version = "latest"
            path    = volumes.value.file
          }
        }
      }
    }
    volumes {
      name = "config"
      secret {
        secret = google_secret_manager_secret.config.secret_id
        items {
          version = "latest"
          path    = "supervisor.toml"
        }
      }
    }
  }
  depends_on = [google_secret_manager_secret_iam_member.access, google_secret_manager_secret_version.config]
}

resource "google_cloud_run_v2_service" "tasks" {
  project             = var.project_id
  name                = local.tasks_name
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_ALL" # authenticated: only the invoker may call it
  deletion_protection = false

  template {
    service_account                  = google_service_account.tasks.email
    timeout                          = "900s"
    max_instance_request_concurrency = 1
    execution_environment            = "EXECUTION_ENVIRONMENT_GEN1"
    scaling {
      min_instance_count = 0
      max_instance_count = var.tasks_max_instances
    }
    containers {
      image = var.image
      dynamic "env" {
        for_each = merge(local.common_env, { ELLMENDER_ROLE = "tasks" })
        content {
          name  = env.key
          value = env.value
        }
      }
      resources {
        limits            = { cpu = var.cpu, memory = var.memory }
        cpu_idle          = true # CPU (and billing) only while a request is served
        startup_cpu_boost = false
      }
      dynamic "volume_mounts" {
        for_each = merge(local.mounted_files, { config = { dir = "/etc/ellmender" } })
        content {
          name       = volume_mounts.key
          mount_path = volume_mounts.value.dir
        }
      }
    }
    dynamic "volumes" {
      for_each = local.mounted_files
      content {
        name = volumes.key
        secret {
          secret = google_secret_manager_secret.secrets[volumes.key].secret_id
          items {
            version = "latest"
            path    = volumes.value.file
          }
        }
      }
    }
    volumes {
      name = "config"
      secret {
        secret = google_secret_manager_secret.config.secret_id
        items {
          version = "latest"
          path    = "supervisor.toml"
        }
      }
    }
  }
  depends_on = [google_secret_manager_secret_iam_member.access, google_secret_manager_secret_version.config]
}

resource "google_cloud_run_v2_service_iam_member" "tasks_invoker" {
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.tasks.name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.invoker.email}"
}

resource "google_cloud_scheduler_job" "tick" {
  project   = var.project_id
  name      = "${var.name}-tick"
  region    = var.region
  schedule  = "* * * * *"
  time_zone = "Etc/UTC"
  # No retries (the default; the next tick follows a minute later).
  http_target {
    http_method = "POST"
    uri         = "${local.tasks_url}/task"
    body        = base64encode(jsonencode({ kind = "tick" }))
    headers     = { "Content-Type" = "application/json" }
    oidc_token {
      service_account_email = google_service_account.invoker.email
      audience              = local.tasks_url
    }
  }
  depends_on = [google_cloud_run_v2_service_iam_member.tasks_invoker]
}

# --- Budget (optional) ------------------------------------------------------------------------

resource "google_billing_budget" "project" {
  count           = var.budget == null ? 0 : 1
  billing_account = var.budget.billing_account
  display_name    = "${var.name} supervisor"
  budget_filter {
    projects = ["projects/${data.google_project.this.number}"]
  }
  amount {
    specified_amount {
      currency_code = "USD"
      units         = tostring(var.budget.amount_usd)
    }
  }
  dynamic "threshold_rules" {
    for_each = [0.5, 0.9, 1.0]
    content {
      threshold_percent = threshold_rules.value
    }
  }
}

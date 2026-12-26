# Plans the module against a mock Google provider (no project needed). Run: terraform test
mock_provider "google" {
  mock_data "google_project" {
    defaults = { number = "123456789012" }
  }
  mock_resource "google_service_account" {
    defaults = { email = "sa@p.iam.gserviceaccount.com", name = "projects/p/serviceAccounts/sa@p.iam.gserviceaccount.com", unique_id = "100000000000000000001" }
  }
  mock_resource "google_cloud_tasks_queue" {
    defaults = { id = "projects/p/locations/us-east4/queues/ellmender-tasks" }
  }
}

variables {
  project_id = "p"
  region     = "us-east4"
  image      = "us-east4-docker.pkg.dev/p/ellmender/supervisor@sha256:0000"
  config     = file("../../ellmender/config.toml")
}

run "plan" {
  command = apply
  assert {
    condition     = output.public_url == "https://ellmender-http-123456789012.us-east4.run.app"
    error_message = "public_url must be the deterministic Cloud Run URL"
  }
  assert {
    condition     = startswith(google_secret_manager_secret_version.config.secret_data, "public_url = \"https://ellmender-http-123456789012.us-east4.run.app\"\ngithub_app_key_file = \"/secrets/github-app/key.pem\"")
    error_message = "config must start with public_url and the mounted secret paths"
  }
  assert {
    condition     = google_cloud_scheduler_job.tick.http_target[0].uri == "https://ellmender-tasks-123456789012.us-east4.run.app/task"
    error_message = "the tick goes to the tasks service"
  }
  assert {
    condition     = alltrue([for s in [google_cloud_run_v2_service.http, google_cloud_run_v2_service.tasks] : one([for e in s.template[0].containers[0].env : e.value if e.name == "ELLMENDER_FEDERATION_SUBJECT"]) == "100000000000000000001"])
    error_message = "both services know the identity that funders trust"
  }
}

run "pypi_and_testpypi_tokens" {
  command = apply
  variables {
    pypi_token_secret     = "ellmender-pypi-token"
    testpypi_token_secret = "ellmender-pypi-test"
  }
  assert {
    condition     = google_secret_manager_secret.secrets["pypi_org_token"].secret_id == "ellmender-pypi-token" && google_secret_manager_secret.secrets["testpypi_token"].secret_id == "ellmender-pypi-test"
    error_message = "both token secrets are managed with the others"
  }
  assert {
    condition     = strcontains(google_secret_manager_secret_version.config.secret_data, "\npypi_token_file = \"/secrets/pypi/token\"\ntestpypi_token_file = \"/secrets/testpypi/token\"\n")
    error_message = "the config points at both mounted tokens"
  }
}

run "testpypi_only" {
  command = apply
  variables {
    pypi_token_secret     = "ellmender-pypi-token"
    pypi_token_ready      = false
    testpypi_token_secret = "ellmender-pypi-test"
  }
  assert {
    condition     = google_secret_manager_secret.secrets["pypi_org_token"].secret_id == "ellmender-pypi-token"
    error_message = "the secret exists, so that a version can be added"
  }
  assert {
    condition     = !strcontains(google_secret_manager_secret_version.config.secret_data, "\npypi_token_file") && strcontains(google_secret_manager_secret_version.config.secret_data, "\ntestpypi_token_file = ") && !contains([for v in google_cloud_run_v2_service.tasks.template[0].volumes : v.name], "pypi_org_token")
    error_message = "only the TestPyPI token is mounted"
  }
}

run "npm_token" {
  command = apply
  variables {
    npm_token_secret = "ellmender-npm-token"
  }
  assert {
    condition     = google_secret_manager_secret.secrets["npm_token"].secret_id == "ellmender-npm-token"
    error_message = "the npm token secret is managed with the others"
  }
  assert {
    condition     = strcontains(google_secret_manager_secret_version.config.secret_data, "\nnpm_token_file = \"/secrets/npm/token\"\n")
    error_message = "the config points at the mounted npm token"
  }
}

run "npm_token_without_a_version" {
  command = apply
  variables {
    npm_token_secret = "ellmender-npm-token"
    npm_token_ready  = false
  }
  assert {
    condition     = google_secret_manager_secret.secrets["npm_token"].secret_id == "ellmender-npm-token"
    error_message = "the secret exists, so that a version can be added"
  }
  assert {
    condition     = !strcontains(google_secret_manager_secret_version.config.secret_data, "npm_token_file") && !contains([for v in google_cloud_run_v2_service.tasks.template[0].volumes : v.name], "npm_token")
    error_message = "the services do not refer to a secret without a version"
  }
}

run "oauth_client_secret" {
  command = apply
  variables {
    oauth_client_secret = "ellmender-oauth-client-secret"
  }
  assert {
    condition     = strcontains(google_secret_manager_secret_version.config.secret_data, "\ngithub_oauth_client_secret_file = \"/secrets/oauth/secret\"\n")
    error_message = "the config points at the mounted client secret"
  }
}

run "oauth_client_secret_without_a_version" {
  command = apply
  variables {
    oauth_client_secret       = "ellmender-oauth-client-secret"
    oauth_client_secret_ready = false
  }
  assert {
    condition     = google_secret_manager_secret.secrets["oauth_client_secret"].secret_id == "ellmender-oauth-client-secret"
    error_message = "the secret exists, so that a version can be added"
  }
  assert {
    condition     = !strcontains(google_secret_manager_secret_version.config.secret_data, "github_oauth_client_secret_file") && !contains([for v in google_cloud_run_v2_service.http.template[0].volumes : v.name], "oauth_client_secret")
    error_message = "the services do not refer to a secret without a version"
  }
}

run "config_with_public_url_is_rejected" {
  command = plan
  variables {
    config = "public_url = \"https://x\"\norg = \"o\"\n"
  }
  expect_failures = [var.config]
}

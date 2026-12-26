variable "project_id" {
  type = string
}

variable "region" {
  description = "Region for Cloud Run, Cloud Tasks, Cloud Scheduler and the state bucket."
  type        = string
}

variable "name" {
  description = "Prefix for all resource names (keep it short: service accounts allow 30 characters)."
  type        = string
  default     = "ellmender"
}

variable "image" {
  description = "Supervisor container image (scripts/build-image.sh), preferably by digest."
  type        = string
}

variable "config" {
  description = <<-EOT
    Supervisor configuration (TOML, see ../supervisor-aws/supervisor.lambda.example.toml) WITHOUT
    `public_url`, `listen`, `state_dir` and the `*_file` secret paths: the module sets public_url
    to the service URL and the secret paths to the mounted Secret Manager secrets.
  EOT
  type        = string
  validation {
    condition     = !can(regex("(?m)^\\s*(public_url|listen|state_dir|github_app_key_file|github_webhook_secret_file|envelope_key_file|pypi_token_file|testpypi_token_file|npm_token_file|github_oauth_client_secret_file)\\s*=", var.config))
    error_message = "Remove public_url, listen, state_dir and the *_file settings from config."
  }
}

variable "pypi_token_secret" {
  description = <<-EOT
    Secret Manager secret id of a pypi.org API token (scoped to the whole account, so that it can
    create projects), mounted as pypi_token_file. Null: no publishing to PyPI. The module creates
    the secret; add its value out of band.
  EOT
  type        = string
  default     = null
}

variable "pypi_token_ready" {
  description = "False while pypi_token_secret has no version: the secret is then created but not mounted."
  type        = bool
  default     = true
}

variable "testpypi_token_secret" {
  description = "Like pypi_token_secret, for test.pypi.org (testpypi_token_file). Independent of it."
  type        = string
  default     = null
}

variable "npm_token_secret" {
  description = <<-EOT
    Secret Manager secret id of an npm granular access token (read and write for the whole scope,
    bypassing 2FA, so that it can create packages), mounted as npm_token_file. Null: no npm
    publishing. The module creates the secret; add its value out of band.
  EOT
  type        = string
  default     = null
}

variable "npm_token_ready" {
  description = "False while npm_token_secret has no version: the secret is then created but not mounted."
  type        = bool
  default     = true
}

variable "oauth_client_secret" {
  description = <<-EOT
    Secret Manager secret id of the client secret of the OAuth app that funders sign in with,
    mounted as github_oauth_client_secret_file; `config` must then set github_oauth_client_id.
    Null: nobody can submit grants. The module creates the secret; add its value out of band.
  EOT
  type        = string
  default     = null
}

variable "oauth_client_secret_ready" {
  description = "False while oauth_client_secret has no version: the secret is then created but not mounted."
  type        = bool
  default     = true
}

variable "secrets_revision" {
  description = "Bump after adding new secret versions so running services pick them up."
  type        = string
  default     = "1"
}

# Both services serve one request per instance (concurrency 1), which Cloud Run requires for
# less than one vCPU. Instances are billed only while serving a request.

variable "cpu" {
  description = "vCPUs per instance (0.08 to 1 with concurrency 1)."
  type        = string
  default     = "0.25"
}

variable "memory" {
  description = "Memory per instance (128Mi to 512Mi for cpu below 0.5)."
  type        = string
  default     = "256Mi"
}

variable "http_max_instances" {
  description = "Concurrent public requests; the cost ceiling under abuse."
  type        = number
  default     = 4
}

variable "tasks_max_instances" {
  description = "Concurrent background tasks (job starts, resumes, the tick)."
  type        = number
  default     = 3
}

variable "budget" {
  description = "Optional monthly budget with alerts at 50/90/100% (to the billing account's admins)."
  type = object({
    billing_account = string
    amount_usd      = number
  })
  default = null
}

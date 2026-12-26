variable "name" {
  description = "Prefix for all resource names."
  type        = string
  default     = "ellmender"
}

variable "lambda_zip" {
  description = "Path of the deployment package built by scripts/build-lambda.sh (provided.al2023, arm64)."
  type        = string
}

variable "config" {
  description = <<-EOT
    Supervisor configuration (TOML, see supervisor.lambda.example.toml) WITHOUT `public_url`,
    `listen`, `state_dir` and the `*_file` secret paths: the module sets public_url to the
    function URL, and on Lambda the secrets come from Secrets Manager and the state lives in
    DynamoDB.
  EOT
  type        = string
  validation {
    condition     = !can(regex("(?m)^\\s*(public_url|listen|state_dir|github_app_key_file|github_webhook_secret_file|envelope_key_file)\\s*=", var.config))
    error_message = "Remove public_url, listen, state_dir and the *_file settings from config."
  }
}

variable "log_retention_days" {
  type    = number
  default = 30
}

variable "http_reserved_concurrency" {
  description = <<-EOT
    Caps concurrent executions of the public HTTP function (cost ceiling under abuse). Leave null
    on new accounts whose total concurrency limit is 10: reserving any would fail there.
  EOT
  type        = number
  default     = null
}

variable "table_deletion_protection" {
  description = "Protect the state table (active grants and jobs) against accidental deletion."
  type        = bool
  default     = true
}

variable "outbound_web_identity_federation" {
  description = <<-EOT
    Enable outbound identity federation in this AWS account, so that Google Cloud funders can
    trust the supervisor without a key. A setting of the whole account: if it is already enabled
    there, import it into this resource. False: Google Cloud funders can only use keys.
  EOT
  type        = bool
  default     = true
}

variable "secrets_revision" {
  description = "Bump after rotating the secret's value so running functions pick it up."
  type        = string
  default     = "1"
}

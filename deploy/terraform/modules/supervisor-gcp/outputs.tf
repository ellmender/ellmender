output "public_url" {
  description = "The supervisor's public URL (its `public_url` and the key document's `endpoint`)."
  value       = local.public_url
}

output "webhook_url" {
  description = "Webhook URL for the GitHub App."
  value       = "${local.public_url}/webhook"
}

output "state_bucket" {
  value = google_storage_bucket.state.name
}

output "add_secrets_command" {
  description = "Adds the three secret values (run from a directory holding the files), then bump secrets_revision and apply."
  value = join("\n", [
    for k, v in { github_app_key = "github-app.pem", webhook_secret = "webhook-secret", envelope_key = "envelope.key" } :
    "gcloud secrets versions add ${google_secret_manager_secret.secrets[k].secret_id} --project ${var.project_id} --data-file ${v}"
  ])
}

output "key_document_command" {
  description = "Prints site/supervisor-key.json for the funding page."
  value       = "ellmender-supervisor pubkey --key envelope.key --endpoint ${local.public_url}"
}

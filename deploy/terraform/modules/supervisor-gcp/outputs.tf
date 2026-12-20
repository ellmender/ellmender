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

output "github_app_kms_key" {
  description = "The Cloud KMS key the services sign GitHub App JWTs with (add /cryptoKeyVersions/N)."
  value       = google_kms_crypto_key.github_app.id
}

output "import_github_app_key_command" {
  description = "Imports a GitHub App key (PEM, path in $PEM) as a new version of the KMS key. Import jobs expire after 3 days, so each run creates one."
  value = join("\n", [
    "job=import-$(date -u +%Y%m%d%H%M%S)",
    "gcloud kms import-jobs create \"$job\" --project ${var.project_id} --location ${var.region} --keyring ${google_kms_key_ring.this.name} --import-method rsa-oaep-3072-sha256-aes-256 --protection-level software",
    "gcloud kms import-jobs describe \"$job\" --project ${var.project_id} --location ${var.region} --keyring ${google_kms_key_ring.this.name} --format 'value(state)'   # wait for ACTIVE",
    "openssl pkcs8 -topk8 -nocrypt -inform PEM -outform DER -in \"$PEM\" -out key.der",
    "gcloud kms keys versions import --project ${var.project_id} --location ${var.region} --keyring ${google_kms_key_ring.this.name} --key ${google_kms_crypto_key.github_app.name} --import-job \"$job\" --algorithm rsa-sign-pkcs1-2048-sha256 --target-key-file key.der",
    "shred -u key.der \"$PEM\"",
  ])
}

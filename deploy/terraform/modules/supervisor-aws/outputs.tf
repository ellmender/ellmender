output "public_url" {
  description = "The supervisor's public URL (also its `public_url` and the key document's `endpoint`)."
  value       = local.public_url
}

output "webhook_url" {
  description = "Webhook URL for the GitHub App."
  value       = "${local.public_url}/webhook"
}

output "secret_arn" {
  value = aws_secretsmanager_secret.supervisor.arn
}

output "put_secret_command" {
  description = "Stores the three secrets (run once, from a directory holding the files)."
  value       = <<-EOT
    jq -n --rawfile k github-app.pem --rawfile w webhook-secret --rawfile e envelope.key \
      '{github_app_key: $k, webhook_secret: ($w | rtrimstr("\n")), envelope_key: ($e | rtrimstr("\n"))}' \
    | aws secretsmanager put-secret-value --region ${data.aws_region.current.region} --secret-id ${aws_secretsmanager_secret.supervisor.arn} --secret-string file:///dev/stdin
  EOT
}

output "key_document_command" {
  description = "Prints site/supervisor-key.json for the funding page."
  value       = "ellmender-supervisor pubkey --key envelope.key --endpoint ${local.public_url}"
}

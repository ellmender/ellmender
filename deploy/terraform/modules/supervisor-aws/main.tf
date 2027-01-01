# The ellmender supervisor on AWS Lambda.
#
#   GitHub webhooks, funding page, workers ──HTTPS──▶ function URL ──▶ <name>-http
#                                                                        │ async invoke
#   EventBridge Scheduler, every minute ──{"kind":"tick"}──────────────▶ <name>-tasks
#
# Both functions run the same binary (scripts/build-lambda.sh). State: DynamoDB. Secrets: one
# Secrets Manager secret whose value you put in yourself (it never passes through Terraform).
# Configuration: an SSM parameter rendered from var.config plus the function URL.

locals {
  http_name  = "${var.name}-http"
  tasks_name = "${var.name}-tasks"
  public_url = trimsuffix(aws_lambda_function_url.http.function_url, "/")
  # A plain string, not a reference: the parameter's value contains the function URL, so the
  # function must not depend on the parameter resource.
  config_parameter = "/${var.name}/supervisor.toml"
}

data "aws_partition" "current" {}
data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

# --- State ---------------------------------------------------------------------------------

resource "aws_dynamodb_table" "state" {
  name                        = "${var.name}-state"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "pk"
  range_key                   = "sk"
  deletion_protection_enabled = var.table_deletion_protection

  attribute {
    name = "pk"
    type = "S"
  }
  attribute {
    name = "sk"
    type = "S"
  }
  ttl {
    attribute_name = "exp"
    enabled        = true
  }
  point_in_time_recovery {
    enabled = true
  }
  server_side_encryption {
    enabled = true
  }
}

# --- Secrets and configuration -----------------------------------------------------------

# Value (JSON): {"github_app_key": "<PEM>", "webhook_secret": "…", "envelope_key": "…"}.
# Set it with the command in the `put_secret_command` output.
resource "aws_secretsmanager_secret" "supervisor" {
  name                    = "${var.name}/supervisor"
  description             = "ellmender supervisor: GitHub App key, webhook secret, envelope key"
  recovery_window_in_days = 7
}

resource "aws_ssm_parameter" "config" {
  name  = local.config_parameter
  type  = "String" # no secrets in the configuration
  tier  = "Intelligent-Tiering"
  value = "public_url = \"${local.public_url}\"\n${var.config}"
}

# --- Functions -----------------------------------------------------------------------------

resource "aws_cloudwatch_log_group" "http" {
  name              = "/aws/lambda/${local.http_name}"
  retention_in_days = var.log_retention_days
}

resource "aws_cloudwatch_log_group" "tasks" {
  name              = "/aws/lambda/${local.tasks_name}"
  retention_in_days = var.log_retention_days
}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
    # Not for a function that somebody creates in another account with this role.
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

data "aws_iam_policy_document" "common" {
  statement {
    sid       = "State"
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:UpdateItem", "dynamodb:Query"]
    resources = [aws_dynamodb_table.state.arn]
  }
  statement {
    sid       = "Secrets"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.supervisor.arn]
  }
  statement {
    sid       = "Config"
    actions   = ["ssm:GetParameter"]
    resources = [aws_ssm_parameter.config.arn]
  }
}

resource "aws_iam_role" "http" {
  name               = local.http_name
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

resource "aws_iam_role" "tasks" {
  name               = local.tasks_name
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

resource "aws_iam_role_policy" "http_common" {
  role   = aws_iam_role.http.id
  policy = data.aws_iam_policy_document.common.json
}

resource "aws_iam_role_policy" "tasks_common" {
  role   = aws_iam_role.tasks.id
  policy = data.aws_iam_policy_document.common.json
}

# The HTTP function hands work to the tasks function.
resource "aws_iam_role_policy" "http_dispatch" {
  role = aws_iam_role.http.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "lambda:InvokeFunction", Resource = aws_lambda_function.tasks.arn }]
  })
}

# --- Identity toward funders' clouds (crates/supervisor/src/federation.rs) -------------------
#
# Both functions assume one role that has no access to anything here. AWS funders trust it
# directly, with an external ID; Google Cloud funders trust the tokens AWS signs for it (outbound
# identity federation, an account-wide setting). Do not rename it: funders' policies name it.

data "aws_iam_policy_document" "federation_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.http.arn, aws_iam_role.tasks.arn]
    }
  }
}

resource "aws_iam_role" "federation" {
  name               = "${var.name}-federation"
  assume_role_policy = data.aws_iam_policy_document.federation_assume.json
}

resource "aws_iam_role_policy" "federation" {
  role = aws_iam_role.federation.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "sts:AssumeRole", Resource = "arn:${data.aws_partition.current.partition}:iam::*:role/*" },
      # Only tokens for funders' trust policies: every audience starts like this.
      {
        Effect    = "Allow"
        Action    = "sts:GetWebIdentityToken"
        Resource  = "*"
        Condition = { "ForAllValues:StringLike" = { "sts:IdentityTokenAudience" = "ellmender:v1:*" } }
      },
    ]
  })
}

resource "aws_iam_outbound_web_identity_federation" "this" {
  count = var.outbound_web_identity_federation ? 1 : 0
}

resource "aws_iam_role_policy" "assume_federation" {
  for_each = { http = aws_iam_role.http.id, tasks = aws_iam_role.tasks.id }
  role     = each.value
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Resource = aws_iam_role.federation.arn }]
  })
}

resource "aws_iam_role_policy_attachment" "http_logs" {
  role       = aws_iam_role.http.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy_attachment" "tasks_logs" {
  role       = aws_iam_role.tasks.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

locals {
  common_env = merge(local.issuer_env, {
    ELLMENDER_CONFIG_PARAMETER = local.config_parameter
    ELLMENDER_SECRETS_ARN      = aws_secretsmanager_secret.supervisor.arn
    ELLMENDER_TABLE            = aws_dynamodb_table.state.name
    ELLMENDER_TASKS_FUNCTION   = local.tasks_name
    RUST_LOG                   = "info"
    ELLMENDER_FEDERATION_ROLE  = aws_iam_role.federation.arn
    # Execution environments read configuration and secrets once, at cold start. Changing these
    # makes Lambda replace them, so a new config or rotated secrets take effect on apply.
    ELLMENDER_CONFIG_SHA256 = sha256(var.config)
    ELLMENDER_SECRETS_REV   = var.secrets_revision
  })
  issuer_env = { for f in aws_iam_outbound_web_identity_federation.this : "ELLMENDER_FEDERATION_ISSUER" => f.issuer_identifier }
}

resource "aws_lambda_function" "tasks" {
  function_name    = local.tasks_name
  role             = aws_iam_role.tasks.arn
  runtime          = "provided.al2023"
  architectures    = ["arm64"]
  handler          = "bootstrap"
  filename         = var.lambda_zip
  source_code_hash = filebase64sha256(var.lambda_zip)
  memory_size      = 256
  timeout          = 300 # starting a job: GitHub writes plus launching a VM
  environment {
    variables = merge(local.common_env, { ELLMENDER_ROLE = "tasks" })
  }
  depends_on = [aws_cloudwatch_log_group.tasks, aws_iam_role_policy_attachment.tasks_logs]
}

resource "aws_lambda_function" "http" {
  function_name                  = local.http_name
  role                           = aws_iam_role.http.arn
  runtime                        = "provided.al2023"
  architectures                  = ["arm64"]
  handler                        = "bootstrap"
  filename                       = var.lambda_zip
  source_code_hash               = filebase64sha256(var.lambda_zip)
  memory_size                    = 256
  timeout                        = 120 # worker reports can trigger a job's finish
  reserved_concurrent_executions = var.http_reserved_concurrency
  environment {
    variables = merge(local.common_env, { ELLMENDER_ROLE = "http" })
  }
  depends_on = [aws_cloudwatch_log_group.http, aws_iam_role_policy_attachment.http_logs]
}

# Three attempts, as MAX_ATTEMPTS in crates/supervisor/src/tasks.rs. Missed webhooks are caught up separately.
resource "aws_lambda_function_event_invoke_config" "tasks" {
  function_name                = aws_lambda_function.tasks.function_name
  maximum_retry_attempts       = 2
  maximum_event_age_in_seconds = 3600
}

# --- Public HTTPS endpoint (TLS certificate managed by AWS) --------------------------------

resource "aws_lambda_function_url" "http" {
  function_name      = aws_lambda_function.http.function_name
  authorization_type = "NONE" # webhooks are HMAC-signed, worker calls attested, grants encrypted
  invoke_mode        = "BUFFERED"
  # No `cors` block: the supervisor answers CORS itself, for the funding page's origin only.
}

# Since October 2025 a public function URL needs both permissions.
resource "aws_lambda_permission" "url_public" {
  statement_id           = "FunctionUrlPublic"
  action                 = "lambda:InvokeFunctionUrl"
  function_name          = aws_lambda_function.http.function_name
  principal              = "*"
  function_url_auth_type = "NONE"
}

resource "aws_lambda_permission" "url_invoke" {
  statement_id             = "FunctionUrlInvoke"
  action                   = "lambda:InvokeFunction"
  function_name            = aws_lambda_function.http.function_name
  principal                = "*"
  invoked_via_function_url = true
}

# --- The tick --------------------------------------------------------------------------------

data "aws_iam_policy_document" "scheduler_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["scheduler.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_iam_role" "scheduler" {
  name               = "${var.name}-tick"
  assume_role_policy = data.aws_iam_policy_document.scheduler_assume.json
}

resource "aws_iam_role_policy" "scheduler" {
  role = aws_iam_role.scheduler.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "lambda:InvokeFunction", Resource = aws_lambda_function.tasks.arn }]
  })
}

resource "aws_scheduler_schedule" "tick" {
  name                = "${var.name}-tick"
  schedule_expression = "rate(1 minute)"
  flexible_time_window {
    mode = "OFF"
  }
  target {
    arn      = aws_lambda_function.tasks.arn
    role_arn = aws_iam_role.scheduler.arn
    input    = jsonencode({ kind = "tick" })
    retry_policy {
      maximum_retry_attempts = 0 # the next tick comes a minute later anyway
    }
  }
}

# --- Health ----------------------------------------------------------------------------------

resource "aws_cloudwatch_metric_alarm" "tasks_errors" {
  alarm_name          = "${var.name}-tasks-errors"
  alarm_description   = "The supervisor's tasks function (webhook processing, tick) is failing."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = aws_lambda_function.tasks.function_name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 3
  threshold           = 5
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
}

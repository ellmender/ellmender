# Plans the module against a mock AWS provider: catches reference cycles and bad expressions
# without an AWS account. Run: terraform test
mock_provider "aws" {
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_data "aws_region" {
    defaults = { region = "us-east-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/mock" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:us-east-1:123456789012:function:mock" }
  }
  mock_resource "aws_dynamodb_table" {
    defaults = { arn = "arn:aws:dynamodb:us-east-1:123456789012:table/mock" }
  }
  mock_resource "aws_secretsmanager_secret" {
    defaults = { arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:mock" }
  }
  mock_resource "aws_ssm_parameter" {
    defaults = { arn = "arn:aws:ssm:us-east-1:123456789012:parameter/mock" }
  }
  mock_resource "aws_lambda_function_url" {
    defaults = { function_url = "https://abc.lambda-url.us-east-1.on.aws/" }
  }
}

variables {
  lambda_zip = "tests/dummy.zip"
  config     = file("tests/config.toml")
}

run "plan" {
  command = apply
  assert {
    condition     = output.public_url == "https://abc.lambda-url.us-east-1.on.aws"
    error_message = "public_url must not end in a slash"
  }
  assert {
    condition     = startswith(aws_ssm_parameter.config.value, "public_url = \"https://abc.lambda-url.us-east-1.on.aws\"\n")
    error_message = "config must start with public_url"
  }
}

# The mock provider makes up the documents' json, so this looks at their statements.
run "services_assume_roles_only_for_this_account" {
  command = apply
  assert {
    condition = alltrue([
      for s in concat(data.aws_iam_policy_document.lambda_assume.statement, data.aws_iam_policy_document.scheduler_assume.statement) :
      anytrue([
        for c in s.condition :
        c.test == "StringEquals" && c.variable == "aws:SourceAccount" && tolist(c.values) == tolist(["123456789012"])
      ])
    ])
    error_message = "a service must not assume a role here on behalf of another account"
  }
}

run "federation_identity" {
  command = apply
  assert {
    condition     = aws_lambda_function.http.environment[0].variables["ELLMENDER_FEDERATION_ISSUER"] == aws_iam_outbound_web_identity_federation.this[0].issuer_identifier
    error_message = "the supervisor knows its token issuer"
  }
}

run "without_outbound_federation" {
  command = apply
  variables {
    outbound_web_identity_federation = false
  }
  assert {
    condition     = length(aws_iam_outbound_web_identity_federation.this) == 0 && lookup(aws_lambda_function.http.environment[0].variables, "ELLMENDER_FEDERATION_ISSUER", null) == null
    error_message = "no issuer, no account-wide setting"
  }
}

run "config_with_public_url_is_rejected" {
  command = plan
  variables {
    config = file("tests/config-with-url.toml")
  }
  expect_failures = [var.config]
}

run "lambda_example_config_is_accepted" {
  command = plan
  variables {
    config = file("supervisor.lambda.example.toml")
  }
}

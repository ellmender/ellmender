# Supervisor on AWS Lambda

This module runs the supervisor as two Lambda functions built from one package. You don't need a
server, a domain or a TLS certificate: GitHub and the funding page talk to the function URL.

| Resource | Purpose |
|---|---|
| `<name>-http` (function URL, public) | `/webhook`, `/v1/grants`, the worker API, `/healthz` |
| `<name>-tasks` (asynchronous invocations) | processes webhook events, starts and resumes jobs, the tick |
| EventBridge Scheduler `rate(1 minute)` | sends `{"kind":"tick"}` to the tasks function: deadlines, liveness, spot resumption, webhook catch-up every 15 min |
| DynamoDB `<name>-state` (on demand, TTL, PITR) | grants, encrypted job records, thread locks, delivery ids, rate counters |
| Secrets Manager `<name>/supervisor` | GitHub App key, webhook secret, envelope key (value set by you, never in Terraform state) |
| SSM parameter `/<name>/supervisor.toml` | the configuration, with `public_url` set to the function URL |
| CloudWatch alarm `<name>-tasks-errors` | failed tasks (no action attached; add an SNS topic if you want mail) |

The cost is dominated by the tick: about 43,000 short invocations a month, which fits in the
Lambda free tier.

The same binary also runs as an ordinary server (see the operator guide). It detects Lambda by
the `AWS_LAMBDA_RUNTIME_API` variable. AWS's new Lambda Web Functions, which let a function just
listen on a port, accept only the `nodejs24.x` runtime and HTTP events, so they cannot run this
Rust binary or its scheduled tick. This module therefore uses the classic
`provided.al2023` runtime contract.

## Deploy

Requirements: Terraform ≥ 1.6, the AWS CLI, `jq`, and an aarch64 cross toolchain
(`gcc-aarch64-linux-gnu`, `rustup target add aarch64-unknown-linux-gnu`).

```sh
# 1. Build the package (arm64, glibc <= 2.34 as on Amazon Linux 2023).
scripts/build-lambda.sh                 # -> target/lambda/supervisor.zip

# 2. Keys, in a private directory (back them up offline).
cargo run --release -p ellmender-supervisor -- keygen --out envelope.key > /dev/null
#    github-app.pem: the App's private key; webhook-secret: the App's webhook secret.

# 3. Configuration: copy and edit supervisor.lambda.example.toml (no public_url, no *_file).
cd deploy/terraform
cp supervisor.lambda.example.toml my-supervisor.toml

# 4. Apply.
terraform init
terraform apply -var region=eu-central-1 -var config_file=my-supervisor.toml

# 5. Store the secrets (run from the directory holding the three files).
terraform output -raw put_secret_command | sh

# 6. Point the GitHub App's webhook at the function and publish the key document.
terraform output -raw webhook_url
terraform output -raw key_document_command   # run it; commit the output as site/supervisor-key.json
curl "$(terraform output -raw public_url)/healthz"
```

Until step 5 is done, every invocation fails with a missing-secret error; that is expected, and
the next invocation retries the cold start. Execution environments read the secret and the
configuration once, at cold start. A changed `config_file` takes effect on `terraform apply`:
its hash is part of the functions' environment, so Lambda replaces running environments. After
rotating the secret, bump `-var secrets_revision=...` and apply.

The function URL stays the same for as long as the `http` function exists. If you destroy and
recreate the function, the URL changes, and then you must update the App's webhook and
`site/supervisor-key.json`.

## State and keys

All supervisor state is in the DynamoDB table. Job records hold funders' decrypted credentials
and worker session keys, so they are encrypted with AES-256-GCM. The key is derived from the
envelope key, so DynamoDB never sees them in clear. Grants are stored still encrypted to the
envelope key. Anyone with read access to both the table and the secret can read all active
grants; restrict both accordingly. Only the two function roles have access by default.

`table_deletion_protection` (default on) guards against `terraform destroy` removing active
grants. Turn it off first if you really want to remove everything.

## Testing the module

`terraform test` plans and applies the module against a mock AWS provider (no account needed).
It checks that the function URL ends up in the configuration and that a config file containing
`public_url` is rejected. `scripts/lambda-contract-test.sh` runs the binary against a mock
Lambda Runtime API.

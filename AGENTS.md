# Working on this repository

Notes for coding agents and developers. `README.md` is for users: keep code paths, repository layout
and development instructions out of it.

## Layout

| Path | What |
|---|---|
| `prompts/constitution.md` | The system prompt, compiled into the worker. Its SHA-256 is published with every job's result. |
| `prompts/reviewer.md`, `prompts/reviewed-work.md` | For jobs with `review_changes`: the reviewer's task, and how the maintainer agent works there. |
| `crates/core` | Envelope crypto, policy, SigV4, GCP auth, identity introspection, LLM clients, attestation verification, VM launch, GitHub client, worker channel. |
| `crates/supervisor` | The daemon: funding endpoint and grant store, webhooks and catch-up, job orchestration, worker API, audit log and ledger, org-action policy, takedowns. |
| `crates/worker` | Runs inside the worker VMs: attestation, the agent loop and its tools. |
| `site/` | The client-side funding page. |
| `viewer/` | The client-side job viewer (GitHub Pages): shows records and transcripts straight from the public repositories. |
| `deploy/terraform` | Terraform modules for the supervisor (AWS Lambda, Google Cloud), the GitHub organization, and the main instance. |
| `deploy/measured-boot-runner` | The image that VMs of jobs boot. General purpose: it measures a script from the metadata into the TPM and runs it. |
| `docs/` | Architecture, threat model, funder guide, operator guide. |

## Conventions

- AWS: use `us-east-1` everywhere (deployments, defaults, examples, test fixtures), unless a test or
  example is specifically about another region or several.

## Tests

```sh
cargo test --workspace --locked     # unit tests (crypto vectors, policy, attestation claims, …)
node --test tests/js/*.test.mjs     # funding page and job viewer
./scripts/compat-test.sh            # browser envelope code ↔ Rust decryption, end to end
./scripts/lambda-contract-test.sh   # the supervisor against a mock Lambda Runtime API
./scripts/measured-boot-test.sh     # the image's run-measured-script and the worker's boot script with a software TPM (Docker)
./scripts/terraform-setup-test.sh   # the setup commands shown to funders
(cd deploy/terraform/modules/supervisor-aws && terraform init -backend=false && terraform test)   # mock provider; same for supervisor-gcp
cargo run -p ellmender-supervisor -- constitution   # constitution hash
```

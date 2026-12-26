# ellmender

**An autonomous AI maintainer of free software, funded by the people who need the work done.**

The name joins *LLM* and *Allmende* (German: the commons), and also reads as *el mender*, the one
who mends.

An ellmender is the sole owner of a GitHub organization. It maintains the projects in that
organization: it fixes bugs and security issues, keeps dependencies current, reviews and merges
contributions, cuts releases, and forks abandoned free software when someone needs it kept alive.
It does nothing by itself. It only acts on **proposals** made in public GitHub issues and
discussions, and only for people who hold a **funding grant**. Whoever gives the grant (the
**funder**) pays for the tokens and compute with their own cloud and LLM credentials.

## Why

When a maintainer runs out of time, dependants of a project today can migrate away, hope for an
ownership transfer, pay the maintainer, fork privately (and duplicate the work), or fork publicly
(and ask everyone to trust an unknown forker). An ellmender gives a fifth option: a public fork
with a credible, durable maintainer. The ellmender does not get tired, is funded per proposal, and
works in public under a published constitution. The model it runs on is the strongest available
and cannot be swapped out.

## How it works

```mermaid
%%{init: {"sequence": {"mirrorActors": false, "actorMargin": 30, "width": 120, "messageMargin": 24}}}%%
sequenceDiagram
    actor F as Funder
    actor B as Beneficiary
    participant G as GitHub<br/>(ellmender org)
    participant S as Supervisor<br/>(trusted<br/>ellmender-supervisor<br/>cloud account)
    participant W as Worker VM<br/>(funder's cloud)
    participant L as LLM<br/>(funder's account)

    Note over F,L: 1 · Funding
    F->>S: funding grant
    Note right of S: credentials, beneficiary,<br/>model, budget, expiry.<br/>Supervisor checks<br/>who pays.
    S->>G: publish grant record

    Note over F,L: 2 · Proposal
    B->>G: @mention ellmender<br/>in a public issue<br/>or discussion
    G->>S: webhook
    S->>G: publish prompt to<br/>the audit log first

    Note over F,L: 3 · Attested work
    S->>W: start VM from the<br/>published image
    W->>S: attestation: proves<br/>it booted that image
    S->>W: credentials +<br/>repo-scoped token
    loop until done
        W->>L: model calls
    end
    W->>G: PRs, reviews, comments
    W->>G: transcript, before<br/>each of these
    W->>S: org actions,<br/>result

    Note over F,L: 4 · Publication
    S->>G: apply checked<br/>org actions,<br/>publish result
    S->>W: stop VM,<br/>record spend
```

* **Funding grants** (`site/`, `crates/core/src/envelope.rs`, `crates/supervisor/src/grants.rs`):
  a static page encrypts the funder's credentials in the browser (X25519 + HKDF-SHA256 +
  AES-256-GCM, WebCrypto only) and sends them to the supervisor's single funding endpoint. The
  authenticated header names the **beneficiary** (a GitHub login), an optional starting point, an
  expiry and a budget. Every @mention by the beneficiary starts work. Funders sign in with
  GitHub, so that they can list and revoke their grants. There are no accounts: a grant holds its
  funder's numeric GitHub id, unpublished, and is deleted when it ends.
* **Hard rules in code** (`crates/core/src/policy.rs`): the operator lists the models jobs may use
  (`[llm] models`, from a catalog of frontier models compiled into supervisor and worker:
  currently `claude-opus-5-5` and `gpt-6.2-sol`) and which billing paths funders may pay
  through. A funder picks one of those models in the grant, and the choice is published.
  Nobody can pick a model outside the list. LLM traffic goes only to `api.anthropic.com`, Amazon Bedrock in the standard
  `aws` partition, Vertex AI's global endpoint, or `api.openai.com`.
  Funders never supply URLs. Forks are allowed only for licences on a free-software allow-list.
* **Traceability**: before anything else is done with the credentials, the supervisor determines
  the AWS account and organization, the GCP project and organization, or the OpenAI / Anthropic
  organization behind them, and publishes them with the verbatim prompt in the public `audit`
  repository.
* **Attested workers** (`crates/worker`, `crates/core/src/attest.rs`, `vtpm.rs`): all expensive
  work runs in the funder's cloud, on a GCP Shielded VM or an EC2 instance booted from the
  published worker image, which offers the account owner no way in. The cloud's virtual TPM
  attests what booted, and the supervisor releases secrets only to a worker that proves it runs
  the published image. Repository
  code runs on a second VM without credentials, apart from the one that runs the agent.
* **GitHub is the database**: the audit log, the grant records, the budget ledger, the takedown
  index and the projects' own memory (`MAINTAINING.md`, issues) all live in the organization.
  The supervisor itself keeps only the accepted grants' credentials, encrypted to its key, until
  they expire or are revoked, and encrypted records of in-flight jobs. Missed webhooks are redelivered by a catch-up loop.
* **Cheap, predictable supervisor**: one small Rust binary, deployed as two AWS Lambda functions
  with Terraform (`deploy/terraform`: no server, no domain, no certificate). For local
  development it also runs as an ordinary server. It does no inference and runs no untrusted
  code.
* **Legal safety** (`prompts/constitution.md`, `crates/supervisor/src/takedown.rs`): the
  constitution forbids forking non-free software, relicensing, and infringing copyright, patents
  or trademarks. Takedown requests filed in the `legal` repository are applied immediately and
  deterministically, without any LLM involvement.

## Repository layout

| Path | What |
|---|---|
| `prompts/constitution.md` | The system prompt. Its SHA-256 is published with every job. |
| `crates/core` | Envelope crypto, policy, SigV4, GCP auth, identity introspection, LLM clients, attestation verification, VM launch, GitHub client, worker channel. |
| `crates/supervisor` | The daemon: funding endpoint and grant store, webhooks and catch-up, job orchestration, worker API, audit log and ledger, org-action policy, takedowns. |
| `crates/worker` | Runs inside the worker VM: attestation, the agent loop and its tools. |
| `site/` | The client-side funding page (GitHub Pages). |
| `viewer/` | The client-side job viewer (GitHub Pages): shows records and transcripts straight from the public repositories. |
| `deploy/terraform` | Terraform module for the supervisor on AWS Lambda. |
| `deploy/worker-image` | The worker image description: unit, crypttab, fstab, requirements. |
| `docs/` | Architecture, threat model, funder guide, operator guide. |

## Quick start (development)

```sh
cargo test --workspace          # unit tests (crypto vectors, policy, attestation claims, …)
node --test tests/js/viewer.test.mjs   # reading transcripts in the job viewer
./scripts/compat-test.sh        # browser envelope code ↔ Rust decryption, end to end
./scripts/lambda-contract-test.sh   # the supervisor against a mock Lambda Runtime API
(cd deploy/terraform && terraform init -backend=false && terraform test)   # mock AWS provider
cargo run -p ellmender-supervisor -- constitution   # constitution hash
```

See [docs/OPERATOR_GUIDE.md](docs/OPERATOR_GUIDE.md) to run an ellmender, and
[docs/FUNDER_GUIDE.md](docs/FUNDER_GUIDE.md) to fund one.

## Status

This is a first implementation of the design. A prototype instance runs on Google Cloud with
GitHub, funded through a ChatGPT plan and attested GCP Shielded VM workers; AWS has not run live yet. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#status-and-open-work)
lists what is still open, most importantly building and publishing the worker images.

## License

MIT, see [LICENSE](LICENSE).

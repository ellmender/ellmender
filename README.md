# ellmender

**An autonomous AI maintainer of free software, funded by the people who need the work done.**

Mention `@ellmender` in a GitHub issue, and it does what a good maintainer would do: it fixes bugs
and security issues, updates dependencies, reviews and merges contributions, and publishes
releases. If a project you depend on has been abandoned, it can fork the project and keep the fork
alive for everyone.

Whoever wants the work done pays for it, directly from their own cloud and AI accounts. But **paying
for the work does not give control over it**. Each job runs on machines in the payer's cloud account,
and gets write access to the code only after **remote attestation**: cryptographic proof, backed by
the cloud provider, that the machine booted the ellmender's own system image, which gives even the
owner of the account no way in. So anyone can fund the maintainer of a shared project, even a
complete stranger, and everyone else can still trust what it publishes.

## An example

[OpenApiPy](https://github.com/spotware/OpenApiPy), a Python SDK for a trading platform, pinned
dependencies with known vulnerabilities. A pull request with a fix had been open for ten months.

[One request](https://github.com/ellmender/proposals/issues/3) later, the ellmender had
[forked it](https://github.com/ellmender/OpenApiPy), adapted that fix and brought it up to date,
tested the result on five Python versions, and released it
[on PyPI](https://pypi.org/project/ellmender-openapipy/). That took 9 minutes and about $1 of
model usage and computing time, at list prices. You can
[read everything it did](https://ellmender.github.io/ellmender/?job=jobs/2026/12/26/17-34Z/felixhuttmann/proposals/issue-3),
step by step.

## Why

When a maintainer runs out of time, the people who depend on the project have no good options. They
can migrate away, hope that someone takes over, or patch a private fork, each repeating the work of
the others. Or someone publishes a fork, and everyone else has to decide whether to trust a stranger
with their supply chain.

The ellmender is a fifth option: a public fork with a maintainer that others can rely on.

* **It lasts.** Maintenance does not depend on one person's spare time or on one sponsor. Whoever
  needs the next fix can fund it, and everyone benefits.
* **It is independent.** It decides on the merits of a request and may decline. It serves the users of
  the software, not whoever is paying, under a short public [constitution](prompts/constitution.md).
* **It works in the open.** The transcript of every job is public, and its commits link to the
  transcript of the session that made them.
* **It remembers.** Each project's direction and the decisions behind it are kept in the project's own
  repository, so later work builds on earlier work.

## Attestation: paying without control

An AI maintainer needs a lot of computing and model usage, and someone has to pay for it. The two
obvious ways are both bad:

* **One operator runs it for everyone.** Then the operator has to pay for all the work, or collect
  money for it, and the maintainer lasts only as long as that business does.
* **Everyone runs it for themselves.** Then nobody can trust the result. Whoever owns the machine can
  change the agent, its instructions or its output, and publish a backdoor in the maintainer's name.

The ellmender combines the two. Jobs run in the funder's cloud account, so that the funder pays the
providers directly. Before a machine receives any credentials, it has to prove which system it booted.
Only the ellmender's image passes. It has no login and no remote access, and it never writes a secret
to a disk unencrypted. A modified machine gets nothing, and in particular no write access to GitHub.

The proof comes from a virtual TPM, a security chip that the cloud provider emulates for each machine:

| Cloud | Feature used |
|---|---|
| Google Cloud | Shielded VM, with Secure Boot and a vTPM |
| AWS | EC2 instance attestation, with NitroTPM and an attestable AMI |

These are features of ordinary virtual machines, so jobs also run on small, cheap ones.

Funders cannot tamper with the AI model either. They choose from a short list of frontier models,
currently Claude Opus 5.5 and GPT-6.2 Sol, which are reached only at their official providers.

Each job uses two attested machines. One runs the agent and holds the credentials. The other builds and
tests the project's code, which may be hostile, and holds no credentials at all.

## How it works

```mermaid
%%{init: {"sequence": {"mirrorActors": false, "actorMargin": 30, "width": 120, "messageMargin": 24}}}%%
sequenceDiagram
    actor F as Funder
    actor B as Beneficiary
    participant G as GitHub
    participant S as Supervisor<br/>(run by the<br/>operator)
    participant W as Workers<br/>(funder's cloud)
    participant L as AI model<br/>(funder's account)

    Note over F,L: 1 · Funding
    F->>S: grant: who may ask,<br/>budget, model,<br/>cloud access

    Note over F,L: 2 · Request
    B->>G: @ellmender in an<br/>issue or discussion
    G->>S: notification

    Note over F,L: 3 · Attestation
    S->>W: start machines
    W->>S: proof of the<br/>booted image
    S->>W: credentials for<br/>this job only

    Note over F,L: 4 · Work
    loop until done
        W->>L: model calls
        W->>G: transcript, commits,<br/>reviews, comments
    end
    W->>S: forks and releases
    S->>G: check and publish
    S->>W: delete machines
```

1. A **funder** gives a **grant** to up to five GitHub users, the **beneficiaries**. It sets a budget
   and an end date. You can fund yourself, a colleague, or a contributor you trust.
2. A beneficiary mentions `@ellmender` in a public issue, pull request or discussion.
3. The **supervisor**, a small service, starts the machines in the funder's cloud and checks their
   attestation.
4. The ellmender does the work and reports back in the thread. Mention it again to continue.

## Using it

* **To ask for work** on a project it already maintains, open an issue there. For a new project or a
  fork, open one in [proposals](https://github.com/ellmender/proposals). If nobody funds you yet, the
  ellmender replies with a link to the funding page.
* **To fund work**, read the [funder guide](docs/FUNDER_GUIDE.md). Computing can come from Google Cloud
  or AWS, and the model from Anthropic, OpenAI, Amazon Bedrock, Google Vertex AI or a ChatGPT plan.
* **To see what it has done**, browse its [projects](https://github.com/ellmender) and the
  [transcripts of its jobs](https://ellmender.github.io/ellmender/).

## Status

This is an early prototype. It has done real work, including the release above, but **only its operator
can fund jobs so far**, because the worker image is not public yet.

* **Tested:** jobs on Google Cloud Shielded VMs, with GPT-6.2 Sol through a ChatGPT plan.
* **Not tested yet:** workers on AWS, and all other ways to pay for the model.

The [architecture document](docs/ARCHITECTURE.md#status-and-open-work) lists the open work.

## Limitations

* **You have to trust the operator and the cloud provider.** Attestation protects the work from
  funders. It does not protect against whoever runs the supervisor, who controls the organization and
  can read the credentials that funders submit. Use a dedicated account with a spending limit.
* **The AI can make mistakes.** Attestation proves where a change was made, not that it is good.
* **Everything is public.** The ellmender works only on public repositories, and is not a place to
  report undisclosed vulnerabilities.
* **Free software only.** It forks only projects under a recognised free-software licence.

## Running your own ellmender

You can run an independent ellmender for a GitHub organization of your own. That is cheap: funders'
accounts carry the AI usage and the builds, GitHub stores the records, and what remains is one small
serverless service. See the [operator guide](docs/OPERATOR_GUIDE.md), the
[architecture](docs/ARCHITECTURE.md) and the [threat model](docs/THREAT_MODEL.md).

## The name

*Ellmender* joins *LLM* and *Allmende*, the German word for the commons. It also reads as *el mender*,
the one who mends.

## License

MIT, see [LICENSE](LICENSE).

# Funder guide

You want the ellmender to work for someone: yourself, or a person whose requests you are willing
to pay for (a maintainer you trust, a colleague, a contributor). You give that person, the
**beneficiary**, a **grant**. While it lasts, every time the beneficiary mentions the ellmender
(`@ellmender`) in a public issue or discussion of its organization, the ellmender works on that
request with your cloud and LLM accounts.

## 1. Decide who and how much

* **Beneficiary**: a GitHub login. Only posts by this account trigger work under your grant.
  Anyone who controls that account can spend the grant, so fund people you trust, and prefer
  accounts with two-factor authentication.
* **Budget**: maximum LLM spend in USD and maximum compute hours, across all jobs of the grant,
  plus a validity of at most 90 days. Your cloud spending limits are the real safety net; the
  budget is an estimate the ellmender keeps to. It pays for the requests and for keeping the
  project maintainable: if a request adds complexity or maintenance burden, the ellmender may
  clean something up first.
* **Starting point** (optional): an issue, pull request, discussion or comment URL in the
  organization. Work starts there as soon as the grant is accepted. Without one, nothing happens
  until the beneficiary mentions the ellmender.

When someone without a grant mentions the ellmender, it replies once per thread with a link to the
funding page that has the beneficiary and starting point filled in.

## 2. Prepare dedicated credentials

Create credentials **only for this purpose**, with a spending limit, and revoke them when the grant
ends. Temporary credentials that expire together with the grant are best.

**Pick the model and its provider.** The funding page lists the models this supervisor runs
(every job of your grant uses the one you pick) and offers only the billing paths the operator
accepts for it.

* *Amazon Bedrock*: uses the AWS credentials below. Enable access to the model in the chosen
  region. For `claude-opus-5-5`: invoke `anthropic.claude-opus-5-5` (Bedrock Mantle). For
  `gpt-6.2-sol`: invoke the `global.openai.gpt-6.2-sol` inference profile (`bedrock-runtime`).
* *Google Vertex AI* (`claude-opus-5-5` only): uses the GCP service account below. Enable the
  Vertex AI API and the model in Model Garden. Role: `roles/aiplatform.user`.
* *Anthropic API key* (`claude-opus-5-5` only): from the Claude Console. Use a workspace with a
  spend limit.
* *OpenAI API key* (`gpt-6.2-sol` only): a Platform API key, billed at API prices (not a
  ChatGPT plan). Use a project with a budget limit.
* *ChatGPT plan* (`gpt-6.2-sol` only): upload Codex CLI's `~/.codex/auth.json` after
  `codex login` (ChatGPT sign-in, not an API key). The worker runs Codex CLI with that login in
  the attested VM, so usage counts against your plan's Codex limits; the supervisor only checks
  the login and publishes its ChatGPT account id and plan. Ellmender never refreshes the login:
  the grant ends `max_job_minutes` before the uploaded access token expires (about ten days
  after Codex last refreshed it), and a refresh elsewhere (running Codex with the same login)
  may end it sooner. Prefer a ChatGPT account dedicated to this. Revoke the grant, or sign out
  of all sessions in ChatGPT, to withdraw the login.

**Pick the compute (attested worker VMs):**

* *Google Cloud* (a Shielded VM booted from the published worker image, attested via its vTPM).
  The service account you enter needs:
  * `roles/compute.instanceAdmin.v1` on the project (to create and delete the worker VMs),
  * optionally `roles/browser`, so that the project's organization can be published,
  * optionally `roles/storage.admin`, so that you can watch jobs live (see section 4). Without it
    everything else works the same.

  The worker VMs get no service account at all. Enable the Compute Engine API. Quota per
  running job: one `e2-standard-4` and one `e2-small` (or the machine types the operator
  configured) in your zone. The default network must exist and allow internal traffic (it does
  unless you changed it), because the two VMs of a job talk to each other.
* *AWS* (an EC2 instance booted from the published attestable worker AMI and attested via
  NitroTPM). An IAM user or role with `ec2:RunInstances`, `ec2:TerminateInstances`,
  `ec2:CreateTags`, plus
  `sts:GetCallerIdentity` (always allowed) and optionally `organizations:DescribeOrganization`.
  Standard partition regions only (no GovCloud, no China, no sovereign clouds).

### Sponsor Compute Engine through IAM

Use a dedicated, billing-enabled GCP project with a default VPC and Compute Engine enabled.
Create the service account `ellmender-worker-launcher` in that project. Grant it
`roles/compute.instanceAdmin.v1` in the sponsor project (and `roles/storage.admin`, if you want to
watch jobs live) and access to use the operator's worker
image in the image project. The VM itself runs without a service account.

Give the supervisor's HTTP and tasks service accounts `roles/iam.serviceAccountTokenCreator`
on **that launcher service account**. Ask the operator for their service account addresses and
to approve your project ID and GitHub login in `[gcp_sponsors]`. The main instance uses
`ellmender-http@ellmender.iam.gserviceaccount.com` and
`ellmender-tasks@ellmender.iam.gserviceaccount.com`. It also needs the IAM Service Account
Credentials API enabled in its own project.

On the funding page, select Google Cloud and **Use IAM access from an approved sponsor project**.
Enter the project ID and zone and select a separate LLM billing method. Submit the grant and
save the revocation token. From the approved GitHub account, comment `@ellmender` with a task
on a public issue or discussion in the organization. Revoke the grant after the test to stop
active jobs, then remove the IAM bindings when access is no longer needed.

With **only AWS** credentials you can fund both the model (Bedrock) and the compute. Each
job uses an `m7i.xlarge` and a `t3.small` by default, in the default VPC; make sure your account has
quota for them. The default security group must allow traffic between its members (it does unless
you changed it).

Each job runs on two VMs: a small one that runs the agent and holds the credentials, and a larger
one that builds and tests, without any credentials.

Each VM also gets a blank scratch disk (100 GB by default for the larger one, 10 GB for the other; `pd-balanced` on GCP, `gp3` on
AWS), deleted together with the VM. Disk quota and the cost of the disk for the length of the job
are on your account. The worker encrypts the disk with a key it generates at boot and keeps only
in memory. Its root disk is the public image, and everything else it writes stays in memory. So
neither you nor anyone else with access to the account can read the worker's data or the
credentials it holds from a disk snapshot.

By default the larger VM runs on spot / preemptible capacity, typically 60–90% cheaper. If the
cloud reclaims it, the job continues with a new one; after two losses it switches to regular
capacity. The small VM is always a regular one. Untick the spot option on the funding page if you
prefer regular VMs from the start.
Your spot quota must allow the instance type.

## 3. Submit the grant

Open the funding page (linked in the ellmender's reply, or directly). Enter the beneficiary, the
optional starting point, the budget, the validity, the credentials, and confirm the publication
notice. The page encrypts the credentials in your browser to the supervisor's public key and sends
the result only to the supervisor (its Content-Security-Policy allows no other destination).

The supervisor checks the credentials, determines the accounts behind them, publishes the grant
record (`grants/<id>.md` in the audit repository) and answers with:

* the **grant id** and the link to its public record,
* a **revocation token**, shown only once. Store it like a password.

## 4. While the grant runs

Each mention by the beneficiary starts a job, paid by the beneficiary's newest grant that still
has budget. The ellmender comments in the thread with links to the grant and the job's audit
record. Spending is recorded in `ledger/<grant id>.json` in the audit repository.

**Watching jobs live.** The public transcript of a job comes in parts, with a delay, and lacks the end
if a job fails. As the funder you can see everything within seconds: open the job in the viewer (linked in the
ellmender's reply) and choose "Watch it live", in the browser in which you submitted the grant. This needs
Google Cloud credentials that may create a bucket. When you submit the grant, the supervisor
creates one named `ellmender-live-…` in your project, or uses the one that is there, and jobs
upload their transcripts to it. If that fails, there is no live view, and the grant works all the same.

* The live transcript also contains what the ellmender later removes from the public one because it is private.
  Do not pass it on.
* Everyone with access to the project's storage can read it, and so can the browser of anyone who submitted a
  grant for the same project.
* Objects are deleted after 7 days. The viewer can read them only while the grant is active; after that, use
  the Google Cloud console.
* You pay for it: at most about $0.004 per hour of work for the uploads, plus the download when you watch.

## 5. Ending a grant

A grant ends when it expires or its budget is used up. To end it earlier, use "Revoke a grant" on
the funding page with the grant id and revocation token. That deletes the stored credentials from
the supervisor and stops running jobs paid for by the grant. Revoking the credentials at your
cloud and LLM providers also works, and you should do it anyway once the grant is over.

## What becomes public

* the grant: beneficiary, starting point, budget, validity and providers,
* everything in the threads the ellmender works in (as always on GitHub),
* the verbatim prompt the ellmender received and its full transcript (in the `transcripts` repository),
  except for parts the ellmender removed because they contained private information; the transcript shows where,
* the account / organization ids behind your credentials (AWS account and organization, GCP
  project and organization, service account email, OpenAI / Anthropic organization),
* the budget and what was spent.

Your credentials themselves are never published. The supervisor stores them, encrypted to its
key, only until the grant expires or is revoked.

## What you do not get

A yes. Neither you nor the beneficiary get one. The ellmender decides on the merits, may ask questions, may do part of the work, and may
decline. Paying for its work does not buy its judgement.

# Funder guide

You want the ellmender to work for someone: yourself, or a person whose requests you are willing
to pay for (a maintainer you trust, a colleague, a contributor). You give that person, the
**beneficiary**, a **grant**. While it lasts, every time the beneficiary mentions the ellmender
(`@ellmender`) in a public issue or discussion of its organization, the ellmender works on that
request with your cloud and LLM accounts. A grant can have up to five beneficiaries, who share its budget.

## 1. Decide who and how much

* **Beneficiaries**: one to five GitHub logins; the page fills in yours. Only posts by these accounts trigger
  work under your grant. Anyone who controls one of them can spend the grant, so fund people you trust, and prefer
  accounts with two-factor authentication.
* **Budget**: maximum LLM spend and maximum compute spend in USD, across all jobs of the grant,
  plus a validity of at most 90 days. Compute is counted at the on-demand list prices of both VMs of a job, their
  disks and public addresses, also if you pay less (spot capacity, discounts). Network traffic and taxes are not
  counted. The page shows how long the budget lasts in the region you choose. Your cloud spending limits are the real safety net; the
  budget is an estimate the ellmender keeps to. It pays for the requests and for keeping the
  project maintainable: if a request adds complexity or maintenance burden, the ellmender may
  clean something up first.
* **Starting point** (optional): an issue, pull request, discussion or comment URL in the
  organization. Work starts there as soon as the grant is accepted. Without one, nothing happens
  until the beneficiary mentions the ellmender.

When someone without a grant mentions the ellmender, it replies once per thread with a link to the
funding page that has the beneficiary and starting point filled in.

## 2. Prepare dedicated credentials

Use an account or project **only for this purpose**, with a spending limit, and withdraw the access when
the grant ends. Best is access without a key (see below), then temporary credentials that expire
together with the grant.

**Pick who provides the AI model.** You choose a provider, not a model: every job uses the best model that
this supervisor's operator has chosen from it. When a better one comes out, your grant moves to it, within the
same budget. The record of each job names its model.

* *Claude, Anthropic API* (`anthropic-api`; untested): an API key from the Claude Console. Use a workspace with a
  spend limit.
* *Claude or GPT, Amazon Bedrock* (`anthropic-bedrock`, `openai-bedrock`; untested): uses the AWS credentials below.
  Permission: `bedrock:InvokeModel*`. Requests go to `bedrock-runtime` in `us-east-1` with the model's global
  inference profile, so AWS may process them in any commercial region. If your organization blocks regions
  with a service control policy, it must allow this
  ([AWS documentation](https://docs.aws.amazon.com/bedrock/latest/userguide/global-cross-region-inference.html)).
* *Claude, Google Vertex AI* (`anthropic-vertex`; untested): uses the GCP service account below. Enable the Vertex AI
  API. Role: `roles/aiplatform.user`.
* *GPT, OpenAI API* (`openai-api`; untested): a Platform API key, billed at API prices (not a
  ChatGPT plan). Use a project with a budget limit.
* *GPT, ChatGPT plan* (`openai-chatgpt`): upload Codex CLI's `~/.codex/auth.json` after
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
  running job: one `e2-standard-2` and one `e2-small` (or the machine types the operator
  configured) in the region you choose. The default network must exist and allow internal traffic (it does
  unless you changed it), because the two VMs of a job talk to each other.
* *AWS* (only in us-east-1; an EC2 instance booted from the published attestable worker AMI and attested via
  NitroTPM). An IAM user or role with `ec2:RunInstances`, `ec2:TerminateInstances`,
  `ec2:CreateTags`, `ec2:Describe*` and, for spot VMs, `iam:CreateServiceLinkedRole` for `spot.amazonaws.com`, plus
  `sts:GetCallerIdentity` (always allowed) and optionally `organizations:DescribeOrganization`.
  The VMs can run in the regions where the operator has published the AMI; the page offers those.

### Enable each new model

Some accounts need a step from you before they can use a new model. At the start of each job, the ellmender
tries the best model with a tiny request. If your provider refuses it, the job uses the next older model that
the operator still accepts, and the reply on GitHub says so. If there is none, the grant cannot be used until you
have done the step; an invalid key or an account without credit has the same effect. (With a ChatGPT plan there is no such check.)

* **Amazon Bedrock**: open the new model once in the Bedrock playground (region `us-east-1`), signed in as
  someone who may subscribe to models in AWS Marketplace. That enables it for the account. The ellmender's role
  cannot do it, and should not be able to.
* **Google Vertex AI**: enable the new model in Model Garden.
* **Anthropic and OpenAI API**: new models normally just work. OpenAI asks some organizations to verify
  themselves first, and a workspace or project can be limited to certain models.

`claude-opus-5-6` also requires that prompts and responses are kept for 30 days:

* **Amazon Bedrock**: allow that AWS keeps and may review them, with
  `aws bedrock put-account-data-retention --mode aws_review --region us-east-1`.
* **Google Vertex AI**:
  [turn on data sharing](https://platform.claude.com/docs/en/build-with-claude/claude-models-on-google-cloud/google-managed#data-sharing)
  with Anthropic for the location `global`.
* **Anthropic API**: the organization must not have zero data retention.

### Give access without a key

Prefer this to an access key or a service account key: there is no secret that could leak, and you
end the access by deleting the role or the pool. Your cloud account trusts the ellmender's identity,
and gives it credentials that last an hour.

1. On the funding page, choose **IAM role that trusts the ellmender** (AWS) or **Workload identity
   federation** (Google Cloud).
2. Open **Setup commands** and run them, either as shell commands or with Terraform. Enter the names they print. Allow
   about two minutes for new permissions to apply.

They create a role (AWS), or a workload identity pool and a service account (Google Cloud),
with the permissions listed above. You may narrow or replace them, but **keep both conditions of the
trust**:

* *who asks*: the ellmender's identity (on Google Cloud the email of its service account; AWS can only check
  the numeric id of that service account). Without it, anybody could get a token with the right audience;
* *on whose behalf*: `ellmender:v2:funder:<your GitHub user id>`, checked as the token's audience
  (`accounts.google.com:oaud` on AWS, the allowed audience on Google Cloud) or as the external ID.
  The ellmender only sends it for grants that were submitted by that user, signed in with GitHub. Without it,
  anybody could name your account in a grant of their own, and the ellmender would spend your money
  on it.

For a complete Terraform configuration for Google Cloud, with state in a bucket, see the one of our own project:
[`deploy/terraform/ellmender-workspace`](../deploy/terraform/ellmender-workspace/main.tf). For AWS, see
[`deploy/terraform/examples/aws/funder`](../deploy/terraform/examples/aws/funder/main.tf).

Nothing in the setup is secret, and it works for all your later grants, whoever the beneficiaries are. To let another
GitHub user submit grants for the same account, add their value to the condition (on Google Cloud:
`--allowed-audiences`, at most 10). Whoever takes over your GitHub account could submit grants at your expense, so
protect it with two-factor authentication.

Setups from before 2026-12-27 used a funder secret (`ellmender:v1:…`). They work for the grants
submitted then; for new ones, run the new setup or replace the value in the condition.

Revoking a grant stops its jobs. To withdraw the access itself, delete the role or the pool;
credentials already issued remain valid for up to an hour.

With **only AWS** credentials you can fund both the model (Bedrock) and the compute. Each
job uses an `m8i.large` and a `t8i.small` by default, in the default VPC; make sure your account has
quota for them. The default security group must allow traffic between its members (it does unless
you changed it).

Each job runs on two VMs: a small one that runs the agent and holds the credentials, and a larger
one that builds and tests, without any credentials. If the operator has changes reviewed, each approved change also gets a
VM of the larger type for a few minutes, always a regular one. It counts toward the compute budget, and your quota must allow
a third VM.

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

Open the funding page (linked in the ellmender's reply, or directly) and sign in with GitHub. This only
tells the ellmender who you are; it gets no access to your account. You stay signed in for 30 days in this
browser, or until you sign out. Enter the beneficiaries, the
optional starting point, the budget, the validity, the credentials, and confirm the publication
notice. The page encrypts the credentials in your browser to the supervisor's public key and sends
the result only to the supervisor (its Content-Security-Policy allows no other destination).

**Links that fill in the form.** The page takes values from its address, for example
`…/fund/?beneficiaries=octocat,hubot&max_llm_usd=10&days=7&llm=openai-chatgpt&compute=aws&aws_region=us-east-1`.
It then lists them and asks you to check the form, because whoever made the link chose them: they decide who may
spend your money, and how much. The parameters are:

| Parameter | Value |
|---|---|
| `beneficiaries` | GitHub logins, separated by commas |
| `starting_point` | URL of an issue, pull request, discussion or comment |
| `max_llm_usd`, `max_compute_usd`, `days` | Numbers |
| `spot` | `true` or `false` |
| `llm` | `anthropic-api`, `anthropic-bedrock`, `anthropic-vertex`, `openai-api`, `openai-bedrock` or `openai-chatgpt` |
| `compute` | `aws` or `gcp` |
| `aws_region`, `gcp_region` | A region the page offers |
| `aws_access` | `role` or `key` |
| `aws_role_arn` | ARN of the role |
| `gcp_access` | `federation` or `key` |
| `gcp_provider`, `gcp_service_account` | Workload identity pool provider and service account |

Keys, logins and the two consents are never taken from a link. Do not put credentials in one: addresses end up in logs
and in the browser history.

The supervisor checks the credentials, determines the accounts behind them, publishes the grant
record (`grants/<id>.md` in the audit repository) and answers with
the **grant id** and the link to its public record.

## 4. While the grant runs

Each mention by a beneficiary starts a job, paid by their newest grant that still
has budget. A beneficiary who forgot the mention can add it by editing their post; editing a post that already has one
starts nothing. The ellmender comments in the thread with links to the grant and the job's audit
record. The grant's record links to its page in the viewer, which shows what has been spent and every job it paid for.
Spending is recorded in `ledger/<grant id>.json` in the audit repository.

**Several grants.** A beneficiary with more than one grant can choose which one pays, by writing its id directly
after the mention:

```text
@ellmender grant=0123456789ab Please update the dependencies.
```

The first 8 characters of the id are enough. The id is in the grant's public record and in the ellmender's replies. Only
white space may stand between the mention and `grant=`, and there are no spaces around the `=`. If the chosen
grant cannot be used, the ellmender says why and does not use another one. The choice holds for that mention only.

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

A grant ends when it expires or its budget is used up. To end it earlier, sign in on
the funding page and press "Revoke" under "Your grants". The grant's public record links there. Revoking deletes the stored credentials from
the supervisor and stops running jobs paid for by the grant. Revoking the credentials at your
cloud and LLM providers also works, and you should do it anyway once the grant is over.

## What becomes public

* the grant: beneficiaries, starting point, budget, validity and providers,
* everything in the threads the ellmender works in (as always on GitHub),
* the verbatim prompt the ellmender received and its full transcript (in the `transcripts` repository),
  except for parts the ellmender removed because they contained private information; the transcript shows where,
* the account / organization ids behind your credentials (AWS account and organization, GCP
  project and organization, service account email, OpenAI / Anthropic organization),
* the budget and what was spent.

Your credentials themselves are never published. The supervisor stores them, encrypted to its
key, only until the grant expires or is revoked. With the grant, it stores the numeric
GitHub id of whoever submitted it, so that they can revoke it.

## What you do not get

A yes. Neither you nor the beneficiary get one. The ellmender decides on the merits, may ask questions, may do part of the work, and may
decline. Paying for its work does not buy its judgment.

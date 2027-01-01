# Operator guide

You run the supervisor. It runs on AWS Lambda and costs next to nothing, because all inference
and builds run in funders' clouds. There is no server, domain or certificate to look after.

GitHub is the database: the audit log, the grant records, the budget ledger, the takedown index and
the projects' own memory (`MAINTAINING.md`, issues) all live in the organization, at no cost to you.
The supervisor itself keeps only the credentials of accepted grants, encrypted to its key, until they
expire or are revoked, and encrypted records of in-flight jobs. It does no inference and runs no
untrusted code.

## 1. GitHub

1. Create a **free organization**, e.g. `ellmender`. Add the repositories `audit` and
   `transcripts` (public, with a first commit), `legal` (public, with an issue template for takedown requests) and `proposals` (public,
   discussions enabled).
2. Create a **GitHub App** owned by the organization:
   * Webhook URL `<supervisor public URL>/webhook` with a random secret (on Lambda, set it after
     `terraform apply`).
   * Repository permissions: Administration (read & write, used only by the supervisor for
     forks, renames, archiving and takedowns), Contents, Issues, Pull requests, Discussions,
     Repository security advisories, Workflows (read & write), Metadata, Checks and Actions (read).
     Job tokens request all of these except Administration, so no job can start if one is missing.
   * Organization permissions: Administration (read & write, to create repositories).
   * Events: Issues, Issue comment, Discussion, Discussion comment.
   * Install it on the organization for **all repositories**.
   * Do not give the organization Actions secrets or self-hosted runners that forks can use: jobs
     can change the workflows of the repositories they maintain.
   [`deploy/terraform/github`](../deploy/terraform/github) records these App settings as a
   manifest (`github-app.json`) and creates the repositories with Terraform.
3. Create an **OAuth app** owned by the organization (Settings → Developer settings → OAuth Apps), with
   which funders sign in. GitHub does not review it, and it can only be created on the website.
   * Authorization callback URL: exactly `funding_page`. Leave the device flow off.
   * Generate a client secret. Set `github_oauth_client_id` in the configuration, and store the secret:
     in Secret Manager with `oauth_client_secret` in the GCP module (first apply with
     `oauth_client_secret_ready = false`, which only creates the secret; add the value, set the
     client id, remove that line and apply again), as `"oauth_client_secret"` in the Secrets Manager
     document on AWS, or with `github_oauth_client_secret_file` in server mode.
   Until this is done, nobody can submit grants. Do not use the GitHub App for this: signing in needs none
   of its permissions.
4. Make the App the organization's operator. Keep your own account for emergencies and
   counter-notices only.

## 2. Supervisor on AWS Lambda

Follow [the README of the AWS module](../deploy/terraform/modules/supervisor-aws/README.md). The public URL is the
function URL, which Terraform prints and also writes into the configuration. All state is in a
DynamoDB table, and the keys are in Secrets Manager.

Commit the output of `terraform output -raw key_document_command` as
`site/supervisor-key.json` (its `endpoint` is the function URL), and publish
`site/` with GitHub Pages (`.github/workflows/pages.yml`), for example as the
`ellmender-supervisor.github.io` repository. The workflow puts the endpoint's origin into the
page's Content-Security-Policy. If the page is not served from the origin of `funding_page`, set
`funding_origin` so that the browser may call `/v1/grants`. Publish nothing else on the page's
origin: every Pages site of an organization shares one, and could read what funders enter. So use an
organization (or a domain) that serves only this page, not the one the ellmender works in.

`viewer/` is a page that shows jobs and their transcripts. It is static and reads the public
repositories from the visitor's browser. To publish it, set the source repository's Pages source to
"GitHub Actions" (Settings → Pages), run `.github/workflows/viewer.yml`, and then set `viewer_url`.
For another organization, change the two repository names and the supervisor's address in
`viewer/transcript.js`, the address in the Content-Security-Policy of `viewer/index.html`, and the
repository in the workflow's condition. A repository has only one Pages site, so publish the
funding page from another one. Never serve the viewer from the origin of the funding page:
transcripts contain text from anyone, and funders enter credentials there. The viewer keeps tokens for live
transcripts in the storage of its own origin, which it shares with every other Pages site of the
organization: publish only sites you trust there.

The table holds accepted grants, still encrypted to the envelope key, and in-flight jobs,
encrypted with a key derived from it. Point-in-time recovery is on. Losing the table only means
that funders submit their grants again.

**Back up `envelope.key` and the App key offline.** Losing them only means rotating them (and
funders submitting their grants again). Leaking `envelope.key` together with the table exposes
the credentials of all active grants. Use a dedicated AWS account and restrict who can read the
secret and the table; by default only the two function roles can.

### Webhook delivery

GitHub does not retry failed webhook deliveries. The supervisor lists the App's recent
deliveries every 15 minutes (on the tick), and asks GitHub to redeliver those that failed (for
example while the supervisor was restarting). No configuration is needed; the App's own
credentials are used.

### Identity toward funders' clouds

Funders can give access without a key by trusting the supervisor's identity
([funder guide](FUNDER_GUIDE.md#give-access-without-a-key)). Both Terraform modules create that
identity, `<name>-federation`: a service account on Google Cloud, an IAM role on AWS. It has no
access to your own resources. Do not delete or recreate it: funders' trust policies name it, and all of
them would stop working.

The AWS module also enables *outbound identity federation*, which Google Cloud funders need. That is a
setting of the whole AWS account; `outbound_web_identity_federation = false` leaves it alone.

## 3. Worker releases

Build the image as described in `deploy/measured-boot-runner/README.md`. One recipe
produces both outputs:

* **GCP**: a GCE image (`worker.gcp_image`) accessible from the sponsor project and the image's
  reference PCRs (PCR4, and zeros for PCR12 and PCR13) in `gcp_attestation`. Any Shielded VM machine type
  works (`worker.gcp_machine_type` for the sandbox VM, default `e2-standard-2`;
  `worker.gcp_proxy_machine_type` for the proxy VM, default `e2-small`).
* **AWS**: a public attestable AMI per supported region (`worker.aws_amis`; funders can run the
  worker VMs only in these regions), plus its reference
  measurements (PCR4, PCR12 and PCR13) in `aws_attestation`. The AWS Nitro root fingerprint is built in.
  [`deploy/terraform/worker-image-aws`](../deploy/terraform/worker-image-aws/main.tf) publishes the image from an
  AWS account of its own, and prints both settings.

Compute budgets are counted at the list prices in `crates/core/src/prices.json`. Refresh them from time to time with
`scripts/update-prices.py`. Add a machine type there before you configure it: the supervisor does not
start with one whose price it does not know.

Funders choose a provider, and `[llm] models` lists the models to use, best first. To move to a new model, release
the worker first (it refuses a model it does not know), then put the new id in front and deploy. All grants for
its providers move to it, and running jobs keep theirs. Some funders have to enable a new model in their account
([funder guide](FUNDER_GUIDE.md#enable-each-new-model)); until they have, their jobs use the next model in the list.
Remove an old model to stop that.

Publish the recipe, the image ids and the measurements. Builds are not reproducible yet, so others cannot check the
measurements by building the image themselves.

### The worker program

The images do not contain the worker. They run a boot script (`crates/core/src/worker-boot.sh`), which the supervisor passes to each
VM, and which downloads the worker. The supervisor's configuration lists the programs it accepts:

```toml
[[worker.programs]]               # the first one is for new jobs
version = "1.1.0"
url = "https://github.com/<org>/<repository>/releases/download/worker-v1.1.0/ellmender-worker-x86_64-linux"
sha256 = "<64 hex digits>"        # in the release notes

[[worker.programs]]               # jobs that started with it may finish
version = "1.0.0"
url = "…"
sha256 = "…"
until = "2027-01-31T18:00:00Z"    # at least max_job_minutes after the deployment
```

To deploy a worker, push a tag `worker-v<version>`. `.github/workflows/worker-release.yml` publishes the program, which
changes nothing yet. Then put it first in the list, give the one before an `until`, and deploy the supervisor. All VMs of a job get the
program that was first when the job started. Without an old entry, its running jobs cannot start further VMs. To go back,
put the old one first again. Delete expired entries at some time.

A supervisor must still understand every worker in its list. Keep changes of `crates/core/src/protocol.rs` compatible
for one release (`#[serde(default)]` for new fields).

## 3a. PyPI releases (optional)

Forks of Python packages are released to PyPI as `<project_prefix><repo>` (default
`ellmender-<repo>`); see `pypi.rs` and [the architecture](ARCHITECTURE.md). Each release names its
index: `pypi` (pypi.org) or `testpypi` (test.pypi.org, for trials). An index is available if its
token is configured, so you can use one of them or both.

1. Create a PyPI account used only for the ellmender, with 2FA. Create an API token for it with
   the scope "Entire account", because a project-scoped token cannot create projects. For
   trials, do the same on test.pypi.org, which has separate accounts and tokens.
2. Store the tokens in Secret Manager and set `pypi_token_secret` and `testpypi_token_secret` in
   the GCP module. For a new pypi.org token, first apply with `pypi_token_ready = false`, which
   only creates the secret; add the value, remove that line and apply again. On AWS, add
   `"pypi_token"` and `"testpypi_token"` to the Secrets Manager document. In server mode, use
   `pypi_token_file` and `testpypi_token_file`.
3. Add a `[pypi]` section to the configuration: `project_prefix` and `dists_repo` (default `dists`; it is reserved).
4. Apply `deploy/terraform/github`. It creates the `dists` repository and commits its build
   workflow, which needs the App's `workflows` permission (`github-app.json`). Accept the
   permission on the installation first.

`ellmender-supervisor publish-pypi --index <pypi|testpypi> --repo <repo> --token-file <file> [--dry-run]
<files…>` applies the same checks to local files and uploads them (default: `testpypi`), which is
useful for trying a token.

## 3b. npm releases (optional)

Packages are released to npm as `@<scope>/<repo>`; see `npm.rs` and
[the architecture](ARCHITECTURE.md).

**This will probably stop working around 2027-02-28**, when npm plans to end direct publishing
with tokens that bypass 2FA and to expire those tokens. Nothing else can create packages without a
person today. `publish_npm` then fails and reports that in the proposal thread. Look for npm's
account-level trusted publishing as the replacement.

1. Create an npm account used only for the ellmender, with 2FA, and with it a (free) npm
   organization. Its name is the scope.
2. Create a granular access token on npmjs.com: bypass two-factor authentication, permission "Read
   and write (publish and stage)", only the organization's scope. Do not select single packages,
   because such a token cannot create new ones. The organization and its packages must not require
   2FA in a way that disallows tokens. Note when the token expires.
3. Store the token in Secret Manager and set `npm_token_secret` in the GCP module. On AWS, add
   `"npm_token"` to the Secrets Manager document. In server mode, use `npm_token_file`.
4. Add an `[npm]` section to the configuration: `scope` and `dists_repo` (default `dists`; it is
   reserved).
5. Apply `deploy/terraform/github`, as for PyPI. It commits the build workflow `npm.yml`.

`ellmender-supervisor publish-npm --repo <repo> --token-file <file> [--dry-run] <tarball>` applies
the same checks to a local `npm pack` tarball and publishes it. npm has no test registry, but
`--registry` accepts a local one such as Verdaccio.

## 3c. Working on itself (optional)

With `source_fork`, jobs can propose changes to the ellmender itself:

1. Fork the source repository into the same organization under another name, e.g. `ellmender-fork`
   (`POST /repos/<org>/<source_repo>/forks` with `organization` and `name`), and set `source_fork` to that name.
2. Ask for changes in issues and pull requests of the source repository, or anywhere else. Jobs push to
   the fork and open pull requests to the source repository, but cannot merge them.
3. Review these pull requests as you would a stranger's, because this review is all that protects the
   ellmender from a manipulated job. Look hardest at workflows, `deploy/`, attestation, token permissions
   and `reserved_repos`. Never add a workflow with `pull_request_target`. To ask for changes, mention the
   ellmender in an ordinary comment on the pull request: comments of a review do not start jobs.
4. Merging deploys neither the worker nor the supervisor, but it does publish `viewer/`.

## 3d. Reviewed changes (optional)

`review_changes = true` has a second conversation with the model approve every change that a job makes outside its
VMs ([how it works](ARCHITECTURE.md#reviewed-changes), [what it cannot do](THREAT_MODEL.md#residual-risks)). It makes jobs
slower and more expensive: each change costs a review, and each approved script a fresh VM of the sandbox VM's type.

The setting applies to jobs that start after it was changed. Everything that is in a default branch by then counts as reviewed.

## 4. Constitution changes

The constitution is compiled into the worker program, and its hash is published in the result of every job. A change takes effect with a
new worker in `[[worker.programs]]`. The supervisor need not have the same one.
Change it only through a public PR to this repository.

## 5. Legal

* Point your organization profile and the `legal` repository README to an operator contact for
  counter-notices.
* `takedown_action = "make_private"` (the default) takes content down within seconds of a
  request. Review every request, restore content after a valid counter-notice, and remove the
  entry from `takedowns/index.json` in the audit repository.

## 6. Local development

`insecure_dev_mode = true` launches no VMs and accepts unattested workers. Run both
workers of a job by hand:

```sh
ellmender-worker --role proxy --job-id <id from the supervisor log> --supervisor-url http://127.0.0.1:8080 \
  --platform insecure-dev --workdir /tmp/proxy
ellmender-worker --role sandbox --job-id <the same id> --supervisor-url http://127.0.0.1:8080 \
  --platform insecure-dev --workdir /tmp/work --no-isolation   # commands run as you, unconfined
```

With `review_changes`, start another worker with `--role runner` and an empty `--workdir` each time the supervisor
log says so.

Audit records of such jobs say `UNATTESTED`. Never enable this on a public deployment.

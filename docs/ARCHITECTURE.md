# Architecture

## Actors

* **Supervisor**: one binary run by the operator, either as a small server or as two AWS Lambda
  functions (see [Supervisor runtime](#supervisor-runtime)). It holds
  the GitHub App key of the organization and the envelope decryption key. It accepts grants,
  receives webhooks, publishes audit records, launches and attests workers, executes
  organization-level actions, and settles budgets. It never runs inference or repository code.
* **Worker**: two attested VMs per job in the funder's cloud account, booted from the same
  published worker image:
  * the **proxy VM** (small, never spot) runs the agent loop with the job's model, using the
    funder's LLM credentials and a short-lived GitHub token that is scoped to the job. It never
    runs or parses repository content;
  * the **sandbox VM** (large, spot by default) runs the tools: commands, files and local git
    operations. It holds no credentials, and is assumed to be compromised by the code it runs.
* **GitHub organization**: the ellmender's projects, the audit log, the transcripts and the ledgers.
* **Funder**: anyone who gives a grant. **Beneficiary**: the GitHub user the grant pays for (may
  be the funder).

## Life of a grant and a request

1. **Grant** (`supervisor/src/grants.rs`). On the funding page the funder enters a beneficiary
   login, an optional starting point (issue / PR / discussion / comment URL), a budget, a validity
   and credentials. The page seals them to the supervisor key and sends `POST /v1/grants`
   (rate-limited per IP and globally; CORS only for the funding page's origin). The supervisor:
   * decrypts the envelope and checks the header: one to five valid logins, not expired, at most 90 days of
     validity, a positive budget, a region with known VM prices, a grant id never seen before (its public record must not exist);
   * for access through a trust relationship (`federation.rs`), gets credentials for an hour at a time:
     with a Google-signed ID token of a dedicated service account (supervisor on Google Cloud), or as
     a dedicated IAM role (supervisor on AWS), which AWS funders let be assumed with an external ID and Google
     Cloud funders trust through tokens that AWS signs (`GetWebIdentityToken`; AWS does not
     exchange those for roles in its own partition). A Bedrock worker gets a session that is limited to Bedrock;
   * validates the payload (`policy.rs`): only standard-partition AWS regions, only the official
     GCP token endpoint, a provider (`llm`) the operator accepts; the grant names no model;
   * chooses the model a job would use now (`models.rs`, see "Agent loop"), which fails if the account can use none;
   * checks the starting point, if any: in the organization, a public repository, not `audit`,
     `legal` or `.github`, and the thread exists;
   * introspects the funding identity (`identity.rs`): STS `GetCallerIdentity` plus
     `organizations:DescribeOrganization` for AWS, `projects.getAncestry` for GCP, the
     `anthropic-organization-id` header of a free `count_tokens` call for Anthropic, and the
     `openai-organization` header of a minimal Responses API request for OpenAI. This is the first use of the
     credentials;
   * publishes `grants/<id>.md` in the audit repository, stores the still-encrypted envelope in
     the state store together with the funder's GitHub id, and returns the grant id;
   * starts a job at the starting point, if there is one.
2. **Request.** The beneficiary mentions the ellmender (`@ellmender` as a whole word) in an issue,
   PR or discussion of a public repository of the organization. Adding the first mention to a post by
   editing it counts too, if its author does it; other edits are ignored. A mention by someone without a
   grant gets funding instructions once per thread and person, with a link that pre-fills the
   funding page.
3. **Admission** (`supervisor/src/jobs.rs`). The webhook signature is verified and duplicates (by
   delivery guid) are dropped. Bots, private repositories and other organizations are ignored.
   The takedown index is checked for legal holds, and the thread must not have a running job. The
   beneficiary's newest grant with enough remaining budget (according to `ledger/<grant>.json`)
   pays, unless the post names another: options can follow the mention (`supervisor/src/mention.rs`) as one
   word of the form `key=value;key=value`, separated from it only by white space. The only option so far is
   `grant`, with a grant's id or its first 8 or more characters. Unknown or malformed options, and a chosen grant
   that is not the requester's or cannot be used, are refused with an explanation: no other grant pays instead. Compute is counted in USD at on-demand list prices (`prices.rs`), from which the job's deadline follows. Grants from
   before 2026-12-27 have a limit in hours instead.
4. **Missed events** (`supervisor/src/catchup.rs`). GitHub does not retry failed deliveries. Every
   15 minutes (claimed in the store, so only one instance runs it), the supervisor lists the App's
   deliveries since its last run, plus one hour and at most 24 hours, and requests redelivery of
   every event without a 2xx response, at most 3 times each.
5. **Audit before action.** `record.md` is committed to the job's folder in the audit repository,
   `jobs/<YYYY>/<MM>/<DD>/<HH>-<MM>Z/<beneficiary>/<repo>/<trigger>` (UTC). `<trigger>` is the post
   that started the job, e.g. `issue-2` or `discussion-7-comment-8050`. If the same post starts
   another job within the same minute, that job is refused rather than the record replaced. It contains the verbatim user prompt, the grant and its funding identities, the
   budget, the model, and the worker program with its SHA-256 (the constitution is part of it). A comment in the thread links
   to it.
6. **Launch** (`compute.rs`) of both VMs at the same time. On GCP: a Shielded VM (Secure Boot, vTPM, any machine type, hard
   `maxRunDuration`, deleted on termination, no service account) booted from the published worker
   image. On AWS: an EC2 instance from the published attestable worker AMI (UEFI, NitroTPM),
   terminated on power-off. Neither image offers interactive access (`deploy/measured-boot-runner`).
   Each VM also gets a blank scratch disk, which the boot script encrypts with a key generated at
   boot. Before attesting, the worker checks that every mount is in memory, on the read-only
   dm-verity root or on that encrypted disk (`worker/src/storage.rs`). Tools and the agent may
   therefore write anything to the work directory.
   The image only measures the boot script in the metadata (`core/src/worker-boot.sh`) into PCR 8 and runs it. The script sets up
   the disk, downloads the worker program, checks its SHA-256, and runs it. For ChatGPT plans it also downloads Codex CLI,
   pinned by its hash, and mounts it with dm-verity. What differs between VMs is in metadata attributes (GCP) or instance tags
   (AWS), and is not measured: the job id, the role, the supervisor's URL, and whether Codex is needed.
   The supervisor's configuration lists the programs by SHA-256 (`[[worker.programs]]`). A job keeps the first one of when it
   started for all its VMs, so a deployment does not disturb it as long as the program stays in the list.
   The same goes for the boot script, which contains the program's URL and SHA-256 and is part of the job's record.
7. **Attestation** (`attest.rs`, `seal.rs`). The worker generates an X25519 key and obtains
   evidence whose nonce is `SHA256(context ‖ supervisor URL ‖ job_id ‖ role ‖ worker_pk)`:
   * GCP (`vtpm.rs`): a TPM2 quote over PCRs 0–15 with the nonce as `extraData`, signed by the
     vTPM's attestation key. The supervisor fetches the signing key from Compute Engine for
     the expected project, zone, and instance name. It verifies the signature and nonce, checks
     that the reported PCRs match the quote, and requires the PCRs of a published image: PCR4, and zeros in
     PCR12 and PCR13, where systemd-stub measures what someone adds to the kernel command line, credentials or system extensions.
   * AWS (`attest.rs`): the NitroTPM attestation document (`nitro-tpm-attest`). The supervisor checks the
     COSE_Sign1 ES384 signature, the certificate chain to the AWS Nitro root (fingerprint built
     in), freshness, the nonce, the worker key (in `user_data`), that `module_id` names the
     instance it launched for this job and role, and the TPM PCRs against the published
     reference measurements of the worker AMI (PCR4 + PCR12, or PCR7).

   Exactly one VM can attest per role and attempt. The supervisor requires PCR 8 to show
   exactly the job's boot script, whose worker program must still be in the list. As soon as a VM has its evidence, and before it talks to
   the supervisor, it extends PCR 8 again. So it can attest only once, and code running there later, even as
   root and with access to the TPM, can never attest as a proxy or for another job.
8. **Job hand-off.** The sandbox VM gets only a random channel key; the proxy gets the same key
   and the sandbox's internal address when it asks for them (`/v1/worker/sandbox`). The
   supervisor seals the job spec to the proxy's key. It contains the LLM
   credentials (for Vertex, a short-lived access token instead of the key), a GitHub installation
   token restricted *by GitHub* to the organization's repositories minus `audit`, `transcripts`, `legal`,
   `.github` and repositories under legal hold, with repository-level permissions only (no
   administration), the budget and the deadline.
9. **Agent loop** (`worker/src/main.rs`, `tools.rs`). The job's model works at high effort.
   The model is chosen when the job starts (`supervisor/src/models.rs`): the first of the operator's models
   that the provider serves and that answers a tiny request. Only a refusal (HTTP 400 to 404) moves on to the next
   model, not a rate limit or an outage, and the reply in the thread says so. ChatGPT plans use the first model unchecked. The job keeps
   its model. The job spec names it, and the worker refuses a model its release doesn't know. Anthropic
   models get the Messages API with adaptive thinking, and their thinking blocks are passed back
   unchanged. OpenAI models get the Responses API, stateless (`store: false`), and their
   encrypted reasoning items are passed back unchanged (`llm/openai.rs`). There is no
   server-side fallback to weaker models: a refusal ends the job.
   Grants funded with a ChatGPT plan run Codex CLI instead (`worker/src/codex.rs`): `codex exec`
   with the funder's `auth.json` in a private tmpfs directory, the constitution as developer
   instructions, and every built-in tool that reads files or runs code switched off (shell,
   unified exec, image viewer, web search, apps, plugins; read-only sandbox, no approvals). Its
   only tools are the ones below, served over MCP by `ellmender-worker mcp-bridge`, which
   forwards each call over a Unix socket to the worker process. Codex runs only on the attested
   proxy VM, never in the supervisor.
   * `bash`, `read_file`, `write_file`, `git_clone`: executed on the sandbox VM
     (`worker/src/sandbox`). Calls and replies are sealed with the channel key and numbered, so
     the funder, who controls the network between the VMs, can neither forge nor replay them.
     Commands run as root in their own process namespace, by default with only a loopback network.
     The VM is the boundary, not these namespaces.
   * `git_push`: the sandbox VM packs the commits that GitHub lacks, and the proxy sends the pack
     to GitHub itself, speaking git's push protocol (`push.rs`). It never runs git on anything
     from the sandbox, so configuration and hooks of a hostile clone have no effect next to the
     token. The proxy decides repository, branch and old commit. Pushes to a maintained
     repository's default branch, including force-pushes, are allowed: the ellmender maintains
     those repositories directly, and their history is kept in the audit logs (below), which the
     ellmender cannot change. Only jobs with reviewed changes, which have `run_script` instead, need a pull request for that.
   * `github`: REST calls. Writes are allowed only under `/repos/<org>/<repo-in-scope>/…`, and
     never to repository settings. Direct writes to the default branch of a maintained repository
     (contents, git refs, merges) are allowed on the same terms, including merging pull requests
     the ellmender did not author: maintaining the project includes merging contributors' work.
     For the ellmender's own source these calls use a separate token (`App::source_permissions`) that
     can write issues and pull requests, but not contents. Changes are pushed to a fork
     (`source_fork`) and proposed from there; a human merges them.
   * Commit messages end with `Ellmender-Transcript: <URL of the job's transcript folder>`, which
     leads from a commit to the session that made it. In clones, a `prepare-commit-msg` hook adds
     the line; to calls of `github` that create a commit (merges, file changes), the proxy adds it.
     It is a convenience, not evidence: the sandbox VM could omit or forge it, and a repository
     that sets its own `core.hooksPath` disables the hook. Commits that GitHub words itself
     ("update branch" of a pull request, syncing a fork) have no link.
   * `org_action`: a request to the supervisor (see below).
   * `redact_info`: removes the latest part of the conversation (see below).
   * `finish`.
10. **Transcript, reports, credentials.** Three independent things leave the proxy VM:
    * **The transcript** (`worker/src/journal.rs`) stays in the VM until the job is about
      to change something with its credentials. Before a push or another GitHub write, and before
      every org action, the proxy commits the unpublished part and the usage so
      far to the `transcripts` repository, as one file and one commit (more if it is large). If that
      fails, the action does not happen. Such an action is also the model's implicit confirmation
      that what came before contains nothing private, and so is `finish`, which publishes the rest.
      Nothing is published without that: if a job ends otherwise (deadline, budget, an error), a
      note gives only the number of entries since the last confirmation. The transcript goes
      to GitHub directly, not through the supervisor. A proxy that crashes loses the transcript and
      usage since its last flush, but nothing it did with its credentials. Commands on the sandbox
      VM publish nothing, also with network access: that VM has no credentials. The attested worker
      enforces this order, not the supervisor. `viewer/` shows a job's record, transcript and
      result in the browser, read directly from GitHub. It finds the parts by trying their names
      in order, so it also works for running and crashed jobs.
    * **Redaction.** Until a part of the transcript is published, the model can take it back with
      `redact_info`, for example after a tool returned credentials or personal data. It names the
      last message to keep. Everything after it disappears from the transcript *and* from the
      model's conversation, and is replaced by a call `receive_warning_from_future_self`, whose
      result is a message the model wrote. So the transcript still shows everything the model acts
      on. A note for readers says how many entries were removed and which tools they called.
      Nothing removed can have changed anything on GitHub or through an org action, because the transcript is
      published before every such change. For the same reason, what was published before stays;
      then the result says so. If the call fails (say, because no message has the quoted text), no
      other tool runs until a redaction succeeds. Where one turn has several calls, the results that the model has
      not seen yet are not published with it. Codex cannot forget a part of its conversation, so
      it is killed and a new one continues from a condensed record of what is left.
    * **Credentials** of a known form are also removed without the model (`worker/src/credentials.rs`), by the
      rules of [Gitleaks](https://github.com/gitleaks/gitleaks) and a few of our own. Each entry is searched when it is
      added. What was found is replaced by `[credential removed: <rule>]` wherever it appears in parts of the
      transcript published from then on, and in the job's summary. The model still sees the value, so here the public
      transcript differs from what the model acts on, and says so at that place.
    * **The live transcript** (`core/src/live.rs`, `worker/src/live.rs`) is for the funder only: every
      entry, unredacted, at most 5 seconds later, up to a crash. The proxy uploads it to a bucket
      in the funder's Google Cloud project. The operator pays for neither the storage nor the traffic.
      The supervisor tries to create the bucket when it accepts a grant; if it can't, there is no
      live transcript. It gives the proxy a token that works only for this bucket, as
      part of the short-lived credentials. The funding page keeps a token of the grant in the
      browser's storage. The viewer is on another origin, so it gets that token through a
      link to the funding page, which redirects back with the token in the fragment.
      `POST /v1/grants/{id}/live` exchanges it for read access to the bucket for at most an hour,
      and the browser reads the parts directly from Cloud Storage. A job never waits for the
      live transcript, except up to 15 seconds at its end, and never fails because of it.
      There is none yet for funders with only AWS credentials.
    * **Reports** carry org actions with the usage so far, and the final result. The supervisor
      executes the actions and enforces the budget.
    * **Short-lived credentials** (GitHub tokens for the job's repositories, for
      `transcripts` and, with `source_fork`, for the ellmender's source, and the access token of Vertex-funded jobs): the proxy asks for new ones
      (`/v1/worker/credentials`) when it is about to use credentials with less than 10 minutes
      left, and after an org action, which may have changed the job's repositories.
11. **Org actions** (`org_actions.rs`) are checked in code. A fork needs a public upstream with a
    license on the allow-list. Repository names are validated. Reserved repositories and names
    under legal hold are refused. The limit is 3 actions per job (configurable).
12. **PyPI releases** (`pypi.rs`) are two org actions, and the worker never sees the PyPI tokens.
    `build_python_dists` resolves a ref of a repository in the job's scope to a commit and sends
    a `repository_dispatch` event to the reserved `dists` repository. Its fixed workflow
    (`deploy/terraform/github/files/dists.yml`) builds the sdist and, unless the project is pure
    Python, wheels with cibuildwheel on Linux (x86_64, aarch64), Windows and macOS. The run
    is titled `dists <repo>@<sha>`. Builds run the project's code, so they never run in the
    supervisor, and never in the source repository, whose releases worker VMs boot.
    `publish_pypi` names an index, PyPI or TestPyPI. Each has its own token and is available if
    that is configured. It finds the successful run by that title and hands the upload to a task.
    The task downloads the artifacts and checks every file: the name and version in its
    metadata match the file name, the project is `<project_prefix><repo>`, all files have one
    version, and no Linux wheel lacks a manylinux / musllinux tag. It then uploads the files with
    the index's account-wide token. The index creates the project on the first upload. The outcome goes to
    the audit log (`pypi-<run>.md` or `testpypi-<run>.md`) and the proposal thread. Binding the project name to the
    repository name stands in for the namespaces PyPI lacks: a job can publish only the
    projects of repositories it may write to.
13. **npm releases** (`npm.rs`) work the same way, with `build_npm_package` and `publish_npm`. The
    workflow `npm.yml` in `dists` installs the dependencies with the project's package manager,
    runs its `build` script and packs it (runs titled `npm <repo>@<sha>`). The task checks the
    tarball: `package.json` names `@<scope>/<repo>` in lower case, is not private, has a semantic
    version and no dependency that only resolves in the checkout, and no file name is ambiguous.
    It then publishes with a token that bypasses 2FA; the first release creates the package. The
    highest stable version gets the tag `latest`, prereleases `next`, fixes for older lines
    `release-<major>.<minor>`. Only the package at the top of a repository is published.
    npm plans to end direct publishing with such tokens (target: 2027-02-28). Trusted publishing
    is no replacement yet, because it cannot create packages.
14. **Lost VMs.** Sandbox VMs run on spot / preemptible capacity by default (funders can opt out in
    the grant). When the proxy can no longer reach its sandbox VM, it asks the supervisor for
    another one (on-demand after two losses, at most 6 replacements) and tells the model that the
    workspace is empty again; the conversation continues. The proxy VM is never spot. Should it
    vanish anyway, the tick notices, terminates both VMs and launches new ones (at most 4 times,
    only with 15+ minutes left). The supervisor takes the lost
    proxy's usage, and a condensed record for the new one, from the published transcript. The new
    proxy continues from what is on GitHub.
15. **Finish.** Both VMs are terminated, the ledger is updated with the LLM cost and compute time,
    and `result.md` is published. A watchdog enforces the deadline even if the worker
    disappears.

## Reviewed changes

With `review_changes = true` in the supervisor's configuration (off by default), a second conversation with the
job's model, the **reviewer**, has to approve every change that a job makes outside its VMs. One successful prompt
injection of the maintainer agent is then not enough to change a repository.

**What the reviewer sees** (`worker/src/review.rs`) has one simple property: every token comes either from the
operator's prompts (`prompts/reviewer.md` and the constitution) or from the output of the maintainer agent.
It sees the proposed call and nothing else: no thread, code, tool output, or earlier verdict. An attacker would have
to make the agent repeat an injection in its own call. Invisible characters are refused.

For this, the input of a call must be what the model wrote. In ellmender's own loop it always is. Codex's code mode
lets the model write programs that compute inputs, so there the reviewed tools are on a second MCP server that Codex
offers only to the model itself (`direct_only_tool_namespaces`), and the worker refuses them on the other server's socket.

**Scripts instead of pushes.** `git_push` does not exist in such a job. The agent works things out in its sandbox
VM and then writes a script that does all of it again. Merging upstream, updating a lock file or running a codemod
produces a lot that is hard to review, but the commands are easy to judge. `run_script` (`worker/src/tools.rs`):

1. The reviewer approves the script, the repository and the branch.
2. The supervisor starts a **runner** VM (`/v1/worker/runner`): the sandbox VM's image and size, attested in a role of its
   own, without credentials, never spot. Each script gets a new one, and a job has at most one at a time. Nothing gets from the sandbox
   VM to it.
3. The runner clones the repository and runs the script with network access. `UPSTREAM_URL` is set to the repository of which
   it is a fork, according to GitHub, so that the reviewer can tell the upstream from a repository that is only
   claimed to be it.
4. If the script succeeds, the runner packs the commit, and the proxy pushes it as described above, without looking into it. The VM is deleted.

**Other changes** go through `github_write` and `org_action`. Rules in code come before the reviewer. `github_write`
has a list of possible calls, none of which changes files. A merge must name a head commit that `run_script` pushed
in this job, and then needs no second verdict. Tags, releases, builds and package releases must name, by its
full id, such a commit or one in the default branch: GitHub also finds commits of strangers' forks under a repository.
To accept a contributor's pull request, the agent therefore writes the change into a script itself. Comments need no approval.

A refusal comes with a reason, and the agent may propose again until the budget is used up. Without a clear verdict
nothing happens. Verdicts are in the transcript, an approval before it takes effect. The job's result has the hash of the reviewer's
prompt. The LLM usage of reviews and the time of runner VMs count toward the grant's budget. The
deadline follows from the price of the two permanent VMs, and each runner VM brings it forward by what it cost. A script starts only if
the budget lasts for its `timeout_secs`, with time to boot before it and to finish the job after it (`ComputeTime`).

Files that a script builds cannot be attached to GitHub releases yet.

## Supervisor runtime

The supervisor handles short requests and does all longer work as **tasks** (`tasks.rs`):
processing a webhook event (GitHub waits only 10 seconds), starting work at a new grant's
starting point, resuming an interrupted job, and the **tick** every minute. The tick checks
deadlines and worker liveness, completes interrupted finishes, and runs the webhook catch-up
when it is due.

A task gets up to three attempts, because something may be unreachable, or a deploy may stop the
supervisor in the middle. Tasks therefore continue what an earlier attempt began. The thread lock
names the task and its job, and the job's record is saved before anything is published, so a
repeated start continues the same job. VMs have fixed names (on AWS, a fixed client token), so none
is launched twice; the tick also repeats a launch that was cut off, after ten minutes. Requests that cannot succeed are refused at once; other problems are reported in
the thread only by the last attempt. GitHub cannot post a comment exactly once: before saying again
that it is working, the supervisor looks for its earlier comment, but other comments may, rarely,
appear twice.

Workers repeat calls that got no answer, or a 5xx, for about two and a half minutes. That is longer
than the supervisor may take for a request. A VM that has attested gets the same session again if it
asks with the same key; any other VM is refused. Reports are numbered: a repeated one gets the stored
answer, and its organization actions do not run again. If the supervisor was stopped while they
ran, the agent is told that they may or may not have happened, and checks on GitHub.

All state lives in a **store** (`store.rs`): items keyed by partition and sort key, with a version
for compare-and-set and an optional expiry. It holds grants, job records, thread locks
(one job per thread), delivery ids (dedupe), rate-limit counters and the catch-up schedule. Job
records contain decrypted funder credentials and the worker's session keys, so they are
encrypted with AES-256-GCM under a key derived from the envelope key, with their store key as
associated data (a record cannot be moved to another job). They
are updated with optimistic concurrency, and finishing is claimed step by step, so a worker's
final report and a concurrent tick never settle a ledger or publish a result twice.

| | Server mode (local development) | AWS Lambda (`deploy/terraform`) |
|---|---|---|
| HTTP | axum on `listen` | function URL of the `http` function |
| Tasks | `tokio::spawn` | asynchronous invocation of the `tasks` function |
| Tick | a 60-second loop | EventBridge Scheduler `rate(1 minute)` → `tasks` |
| Store | `state_dir/state.json` (0600, atomic rename) | DynamoDB (conditional writes, TTL) |
| Secrets, config | files | Secrets Manager, SSM Parameter Store |

The binary switches to Lambda mode when `AWS_LAMBDA_RUNTIME_API` is set, and `ELLMENDER_ROLE`
selects the function. AWS Lambda Web Functions, which run an ordinary HTTP server, would have
removed the runtime contract, but they support only the Node.js runtime and HTTP events, so the
classic `provided.al2023` contract is used (`lambda_http`, `lambda_runtime`). A restart or a new
Lambda execution environment loses nothing: in-flight jobs continue from their records.

## Takedowns

A new issue in the `legal` repository is handled without any LLM. Every repository of the
organization that the issue names is immediately made private (or archived, or only flagged,
depending on configuration). It is added to `takedowns/index.json`, which removes it from every
future worker token. The requester gets an acknowledgment and the operator is mentioned.

## Why these choices

* **Rust, small dependency set, hand-written SigV4.** Every AWS URL is built from an allow-list.
  There is no SDK endpoint resolution or profile / environment configuration that a crafted input
  could steer.
* **Agent loop in the worker, not in the supervisor.** The funder pays for everything
  expensive, and the supervisor stays a fixed-cost process.
* **Cloud-vendor attestation, not hardware-vendor attestation.** The adversary is the funder,
  who owns the cloud account, not the cloud provider (which the funder and the operator already
  trust, and which serves the model in the Bedrock and Vertex cases anyway). A vTPM quote from a
  Shielded VM or a Nitro instance proves which image booted; the image denies the account owner
  any way in. Confidential VMs would add protection against the provider at the cost of machine
  choice (GCP Confidential Space needs N2D / C2D / C3 and a container launcher), so they are not
  used.
* **Small supervisor state.** The store holds only active grants (envelopes still encrypted to
  its key, deleted at expiry or revocation, with the funder's GitHub id), in-flight jobs and short-lived bookkeeping. Losing it
  loses in-flight jobs (their VMs time out by themselves) and active grants (funders submit them
  again). Everything else is on GitHub and in the keys.
* **Lambda instead of a server.** Workers need a cloud with attested VMs (GCP Shielded VM, AWS
  NitroTPM), which smaller VPS providers do not offer, so the project depends on one of the big
  clouds anyway. The supervisor only receives webhooks and makes API calls, so a function URL
  removes the server, the domain and the TLS certificate from the operator's work, and costs
  next to nothing at idle. Server mode remains for local development.
* **Sign-in without accounts** (`signin.rs`). Funders sign in with GitHub so that they can revoke a grant
  without having kept anything. The supervisor stores no users and no sessions, only the funder's numeric
  id (a login can pass to somebody else) in each grant. Funders' clouds can also trust that id
  (`federation.rs`), so a trust relationship needs no secret. The session is
  a token encrypted with a key derived from the envelope key; the browser keeps it, and it
  ends after 30 days. GitHub has no public OAuth clients: its token endpoint requires the client
  secret and sends no CORS headers. So the page takes the code (with PKCE) and the supervisor exchanges
  it, which works from any origin and needs no cookies. The OAuth app is separate from the GitHub App and
  requests no scopes.
* **Grants for a beneficiary instead of accounts or envelopes in comments.** There is no sign-up
  and no payment processing. Binding a grant to a GitHub login makes the check on each mention
  trivial ("does the author hold a grant?"), keeps encrypted credentials out of public threads,
  lets one funder pay for another person's requests, and allows revocation.

## Status and open work

Implemented and unit-tested: envelope crypto (also tested against the browser implementation),
the grant store, the state store (file backend; job records encrypted, versioned and bounded),
the Lambda runtime contract (against a mock Runtime API, `scripts/lambda-contract-test.sh`), the
Terraform module (`terraform test` with a mock provider), mention detection, webhook delivery dedupe and catch-up planning, policy, SigV4 (AWS test vector), webhook verification (GitHub test vector), GCP attestation claim
checks, the worker channel, the Responses API translation, the model catalog and provider
policy, path and scope checks, the channel between proxy and sandbox VM (including replays and lost
VMs), command isolation (in a Debian container), and pushes (against `git receive-pack`).

The main instance runs on Google Cloud. Jobs have run there end to end on two attested GCE Shielded
VMs, with GPT-6.2 Sol through a ChatGPT plan, including forks, merged pull requests and PyPI releases.

Not yet done or not yet verified:

* **Live transcripts** have not been tried with a real bucket and a real job.
* **Reviewed changes** have been used in one small real job (2027-01-01, on Google Cloud), which started one runner VM. No
  runner VM has been started on AWS. Otherwise tested are the rules, a script run with local git, and, with a real Codex, the separation of the tools and the reviewer's verdicts on nine typical scripts.
* **Worker releases.** The GCE prototype boots with Secure Boot, a verified root, and encrypted
  scratch storage, and is public since 2026-12-27. Jobs boot it from another project than the one that
  holds it, but no other funder has used it yet.
  The AWS image is public in us-east-1 since 2026-12-27 (`deploy/terraform/worker-image-aws`). It boots there with the
  expected measurements and gets attestation documents from NitroTPM.
* **Claude on Bedrock** has not been called live. The route (Messages API on `bedrock-runtime` with SigV4
  service `bedrock` and the `global.` inference profile) follows the AWS documentation, whose example
  for this path uses a bearer token.
* **Workers on AWS** have run one small job (2026-12-27, on `m7i.xlarge` and `t8i.small`, with GPT-6.2 Sol through a ChatGPT
  plan), with an earlier worker image. No job has run there on the current image.
* **The access check** for a new model, and the fallback to an older one, are tested only with simulated answers.
* **Other ways to pay for the model** (Anthropic API, OpenAI API, Bedrock, Vertex AI) have not been
  used in a live job.
* **A published image with build provenance.** The image is reproducible, and a GitHub workflow builds and signs it
  (`deploy/measured-boot-runner/README.md`), but the images in use, up to `measured-boot-runner-2`, were built by hand. One has to trust
  whoever built them that their PCR4 belongs to this recipe. The worker program is not reproducible either.
* **The Lambda deployment** has not been applied to a real AWS account. The DynamoDB backend
  (hand-written JSON protocol and SigV4) is not tested against DynamoDB.
* **Context management** for very long jobs (compaction) is not implemented. Jobs are bounded by
  turns, budget and deadline instead.
* **GPT-6.2 Sol on Bedrock** has not been called live. The route (Responses API on
  `bedrock-runtime` with SigV4 service `bedrock` and the `global.` inference profile) follows the
  Bedrock model card, which shows only API-key examples. Vertex AI lists the model as a private
  preview without a documented endpoint, so Vertex is not offered for it yet.

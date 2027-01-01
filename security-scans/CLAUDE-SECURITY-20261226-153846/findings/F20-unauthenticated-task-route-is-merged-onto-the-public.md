# F20 — Unauthenticated /task route is merged onto the public listener when ELLMENDER_ROLE is unset

- Severity: MEDIUM
- Confidence: medium
- Category: Missing Authentication for Critical Function
- Fingerprint: `v3:d68f760d7e1a11853e2a13ec29c06c9d17b06d23ec7da78a6381fc7d4fdf88f4`

**Impact.** Starting work on any funder's grant, impersonating beneficiaries, and potentially running package publish tasks with the org's tokens. Impact is bounded by the grant budgets and by the publish checks, which were not read.

**Where.** `crates/supervisor/src/main.rs:443` in `tasks_router` — CWE-306

**What.** Untrusted source: any HTTP client that can reach the listen address. main.rs:414-429: when the role is empty (serve mode), router(state) is merged with tasks_router(state) (main.rs:428). tasks_router (main.rs:440-455) deserializes any tasks::Task from the body and runs tasks::run with no authentication; the HMAC check exists only in webhook::handle. Sink: tasks::run (tasks.rs:83-104) runs Post through jobs::on_post with forged author, repo and repo_is_public fields; StartAt through jobs::start_at for any grant id, and grant ids are published under grants/&lt;id>.md in the public audit repository (grants.rs:389, audit.rs:8); PublishPypi and PublishNpm reach org_actions publish (artifact checks not read here). Documented deployments avoid this: Terraform sets ELLMENDER_ROLE=http on the public service and tasks on the private one (deploy/terraform/modules/supervisor-gcp/main.tf around lines 323 and 388; supervisor-aws main.tf lines 226 and 243), and the Lambda tasks function has no function URL. The default listen address is 127.0.0.1:8080 (config.rs:127), but the PORT environment variable overrides it to 0.0.0.0 (main.rs:407-408). serve is documented as local development (docs/OPERATOR_GUIDE.md section 6).

**Exploit scenario.** An anonymous client posts a task such as start_at with a grant id taken from the public audit repository, or a post task with a forged beneficiary login, to /task on the exposed listener. The supervisor starts jobs on that grant, spending the funder's budget and using the funder's LLM and cloud credentials.

**Preconditions.**

- serve mode with ELLMENDER_ROLE unset (not used by the shipped Terraform)
- listen address not loopback, or the PORT variable set

**Fix (not verified).** Never merge tasks_router onto a publicly bound listener. Require a shared secret or OIDC check on /task, and refuse to start with an unset role on a non-loopback address.

**Verification.** 2 of 3 verifiers confirmed the flaw.

**Code.**

```
"/task",
```

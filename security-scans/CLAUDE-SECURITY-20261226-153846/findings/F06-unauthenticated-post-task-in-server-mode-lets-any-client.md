# F6 — Unauthenticated POST /task in server mode lets any client start jobs on any grant, publish packages and place takedowns

- Severity: MEDIUM
- Confidence: high
- Category: Missing Authentication for Critical Function
- Fingerprint: `v3:f2d8a65a500b8e0fdf7ea5f92d78fe1493e6dc33d2fc3ad19c00ff7d158a00ee`

**Impact.** Spend of any funder's grant and cloud and LLM credentials, an arbitrary prompt steering the agent with the org's GitHub App permissions, unreviewed releases to PyPI and npm, private issue text published in the public audit log, and takedowns or bot comments on org repositories.

**Where.** `crates/supervisor/src/main.rs:444` in `tasks_router` — CWE-306

**What.** Source: any HTTP client POSTs a JSON body that is deserialized into tasks::Task and run by tasks::run. Sink: in server mode with ELLMENDER_ROLE unset, main.rs:428 merges this router into the same listener that serves /webhook, and tasks_router (main.rs:440-455) has no authentication layer. The webhook checks (signature, bot-author filter, owner check, public-repo check) exist only in webhook::handle (webhook.rs:57-81), so a forged Task::Post skips them. Reached from here: tasks.rs:85 calls jobs::on_post, which trusts post.author and post.repo (jobs.rs:54-60), so pick_grant spends the named beneficiary's grant (beneficiary logins are public in grants/\*.md). org_actions::publish_pypi and publish_npm take run_id, repo, sha, audit_dir and thread from the payload (org_actions.rs:217-263 and 270-304). They skip the find_run checks on commit, branch, workflow and conclusion, and pypi::collect checks only artifacts and project names (pypi.rs:234-244), so any matching dists run can be published with the org's tokens. takedown::handle (takedown.rs:34-84) applies the configured takedown action to repositories named in any thread the caller chooses. Task::StartAt starts work for any grant. The repo string is not validated: it reaches GitHub API paths (core github.rs:267-270, 339-344, path built at 193-196 and normalised by reqwest), and thread() does not check visibility, so private-repo issue text can enter a job prompt and be published in the audit record. THREAT_MODEL.md line 25 says only signed webhook posts by the beneficiary login trigger work, which does not hold in this mode. Not settled: whether an operator exposes this listener publicly without path filtering. The docs present server mode as an operator option (OPERATOR_GUIDE.md lines 120 and 148), and the default listen address is 127.0.0.1:8080 (config.rs:127). Cloud Run and Lambda set ELLMENDER_ROLE explicitly (deploy/terraform/modules/supervisor-gcp/main.tf:323,388; supervisor-aws/main.tf:226,243), so this route is absent or IAM-protected there. Nothing was run.

**Exploit scenario.** An anonymous client POSTs {"kind":"post","post":{...}} naming a funded beneficiary login, a public org thread and a prompt. The supervisor starts a job, launches VMs in the funder's cloud, and spends the funder's LLM budget. It can also POST a publish_pypi task with a dists run id to release an unreviewed build with the org's PyPI token.

**Preconditions.**

- Server mode (serve command) with ELLMENDER_ROLE unset, which is the default in server mode
- The server listener reachable from the internet, as GitHub webhooks require, with no path-level filtering at a proxy or tunnel

**Fix (not verified).** Do not merge tasks_router into the public router in server mode. Serve /task only on a separate listener or authenticate it (for example a shared secret or signed task token), and refuse unauthenticated tasks. Validate repo names against the org's valid-name pattern before any API path is built, and check repo visibility for Post tasks.

**Verification.** 3 of 3 verifiers confirmed the flaw. F6: severity lowered from HIGH to MEDIUM by the panel (confirming votes: LOW, MEDIUM, MEDIUM).

**Code.**

```
post(|axum::extract::State(st): axum::extract::State<Arc<state::AppState>>, axum::Json(task): axum::Json<tasks::Task>| async move {
```

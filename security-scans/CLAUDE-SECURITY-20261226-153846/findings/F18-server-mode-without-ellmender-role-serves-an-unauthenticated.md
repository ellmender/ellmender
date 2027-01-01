# F18 — Server mode without ELLMENDER_ROLE serves an unauthenticated /task route that accepts any task, and PORT moves the bind to all interfaces

- Severity: MEDIUM
- Confidence: medium
- Category: Missing Authentication for Critical Function
- Fingerprint: `v3:a57f2b106c63cd53828dd70c4a6efb8bfcd21ad42c2c6f02c89b1a74d656a449`

**Impact.** Integrity: forged events bypass webhook signature verification, and jobs start and spend funders' budgets on the attacker's chosen threads. Confidentiality is not directly affected.

**Where.** `crates/supervisor/src/main.rs:428` in `serve` — CWE-306

**What.** Untrusted source: any HTTP client that can reach the server. Sink: when ELLMENDER_ROLE is empty, serve merges tasks_router into the public router (main.rs:414-428). tasks_router exposes POST /task, which deserializes any tasks::Task from the body and calls tasks::run with no authentication (main.rs:440-455). Task::Post goes straight to jobs::on_post (tasks.rs:85), which trusts post.author and post.body from the request, so a request with no valid GitHub webhook signature can start work for any beneficiary who has an active grant (jobs.rs:54-68), spending that funder's budget. Task::StartAt also runs a grant's starting point (tasks.rs:87-91). The PORT variable forces the bind to 0.0.0.0 (main.rs:408) even when the config listens on loopback. Checked: the http and tasks roles set by the Cloud Run and Lambda deployments (deploy/terraform modules) never merge this route, so the exposure is limited to server mode. ARCHITECTURE and supervisor.example.toml describe server mode as local development, which lowers the severity.

**Exploit scenario.** An operator runs the serve command on a host where the PORT variable is set and ELLMENDER_ROLE is unset. An internet client POSTs a forged Task::Post JSON naming a funded beneficiary and a thread with the mention text, and the supervisor starts a funded job without any GitHub-signed event.

**Preconditions.**

- Server mode (the serve subcommand) run without ELLMENDER_ROLE
- The process reachable from the network: PORT set in the environment, or listen set to a non-loopback address

**Fix (not verified).** Refuse to serve /task unless ELLMENDER_ROLE=tasks, or gate it with a shared secret. Do not let PORT silently change the bind address away from the configured listen address. Verify events against GitHub before enqueueing them.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
router(state.clone()).merge(tasks_router(state))
```

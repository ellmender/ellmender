# F40 — Unauthenticated worker endpoints return backend and cloud error text in 403 responses

- Severity: LOW
- Confidence: medium
- Category: Generation of Error Message Containing Sensitive Information
- Fingerprint: `v3:2b722f1b6a68a572311242035f0da8764b5965a87f20a718c037e0193ebbba68`

**Impact.** Disclosure of infrastructure identifiers and external-service error text to unauthenticated callers, and funder role or service-account identifiers on the GCP hello path. No credential or job secret is exposed by this path.

**Where.** `crates/supervisor/src/worker_api.rs:28` in `reject` — CWE-209

**What.** Untrusted source: the job_id and body of POST /v1/worker/hello, /credentials, /sandbox and /report (main.rs:360-363, no auth layer). hello_inner (worker_api.rs:36) and attested_job (worker_api.rs:240) call jobs::load(state, id)? before any check that the caller is attested, and jobs::load calls state.store.get (jobs.rs:184-185), so backend error text is produced for any id. The reject function at worker_api.rs:26-29 formats that error into the 403 body. On the hello GCP path, federation errors also reach reject: they include the funder's AWS role ARN and service-account email and the raw STS/IAM response bodies (federation.rs:87, 153, 168). Not verified: the exact text, since I did not run anything, and whether the federation paths are reachable for an attacker-chosen job; the store path is reachable with any id the backend rejects.

**Exploit scenario.** An anonymous client posts a worker request whose job_id is oversize or otherwise rejected by the store. The 403 body carries the backend's error text, which names the state bucket URL or the DynamoDB error. The same path exposes federation error text with funder identifiers when a job's cloud exchange fails.

**Preconditions.**

- Network reach to the supervisor HTTP endpoint (no attestation or session needed for the store error path)
- For the federation text: a job that exists and whose cloud exchange fails

**Fix (not verified).** Make reject return fixed text for internal errors and log the chain; keep specific messages only for deliberate, typed client errors such as attestation mismatches.

**Verification.** 3 of 3 verifiers confirmed the flaw. F40: severity lowered from MEDIUM to LOW by the panel (confirming votes: MEDIUM, LOW, LOW).

**Code.**

```
(StatusCode::FORBIDDEN, format!("{e:#}"))
```

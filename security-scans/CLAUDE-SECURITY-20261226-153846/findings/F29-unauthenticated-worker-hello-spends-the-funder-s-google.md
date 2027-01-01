# F29 — Unauthenticated worker hello spends the funder's Google Cloud credentials before attesting the caller

- Severity: LOW
- Confidence: high
- Category: Missing Authentication for Critical Function
- Fingerprint: `v3:91704a8f7d9133c8c633a0ddecbdd0f77238434725de692b13441111416be752`

**Impact.** Any anonymous client can make unbounded Compute Engine API calls with a funder's credentials for any active GCP job whose VM slot has not yet attested, which lasts until the slot attests or the job ends. This can consume that funder's API quota and load the supervisor, degrading the job's VM management. It does not expose data or let the caller claim a slot.

**Where.** `crates/supervisor/src/worker_api.rs:51` in `hello_inner` — CWE-306

**What.** Source: an anonymous POST to /v1/worker/hello. The route has no auth layer (crates/supervisor/src/main.rs:360) and is public on both clouds (deploy/terraform/modules/supervisor-aws/main.tf:260 authorization_type NONE; deploy/terraform/modules/supervisor-gcp/main.tf:308 invoker_iam_disabled). The input is job_id, which is public because the job record, including its id, is committed to the audit repository (crates/supervisor/src/jobs.rs:322-354; docs/OPERATOR_GUIDE.md:6-7). Sink: line 51 mints a Compute-scoped token from the funder's credentials (jobs.rs:229-241, cached per job for 40 minutes), and when cert_chain is empty, line 55 sends it to Compute Engine (compute.rs:262-270, GET .../getShieldedInstanceIdentity, no per-request cache). Both run before verify_gce_identity (vtpm.rs:278, called at worker_api.rs:56), which is the first point where the caller must prove anything. The only gates before the calls are that the job exists, is not finished, has a free slot for the role, uses GCP, and has gcp_attestation configured; none of them requires the caller to prove anything. hello has no rate limit (the only limiter is on grant and session routes, grants.rs:257-282 and signin.rs:160). Open point: the Google quota for this call is not known, so the availability impact is not quantified. I found no confidentiality or integrity effect: the response carries only error text, the signing key is not returned, and a slot is still claimed only after the quote signature is verified.

**Exploit scenario.** An anonymous client takes an active job id from the public audit repository and repeatedly POSTs /v1/worker/hello with role proxy or sandbox, a fresh worker_pk, and evidence {GcpShieldedVm, cert_chain: \[]}. Each request makes a Compute Engine call with the funder's token, and the request then fails verification, so nothing is gained beyond load on the funder's project and the supervisor.

**Preconditions.**

- A GCP-funded job is in progress with a VM slot (proxy or sandbox) that has not yet attested
- The operator has configured gcp_attestation (config.rs:113 is optional)
- The job id is known; job records with their ids are published in the public audit repository

**Fix (not verified).** Cache the per-instance signing key for the job (it is fixed for the VM) instead of fetching it on every request. Rate-limit /v1/worker/hello per job id and per client address. Consider refusing cert-chain-less GCP evidence, or bounding signing-key lookups per job, before any funder-credentialed call is made.

**Verification.** 2 of 2 verifiers confirmed the flaw. F29: severity lowered from MEDIUM to LOW by the panel (confirming votes: LOW, LOW).

**Code.**

```
let token = jobs::gcp_token(state, &job).await?.context("GCP credentials")?;
```

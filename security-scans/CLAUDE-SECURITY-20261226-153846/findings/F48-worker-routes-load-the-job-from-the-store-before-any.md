# F48 — Worker routes load the job from the store before any attestation or session check, with no throttle, on the shared job partition

- Severity: LOW
- Confidence: medium
- Category: Allocation of Resources Without Limits or Throttling
- Fingerprint: `v3:06ba3c2544fa5709b4446cb8923cec9ba2934bb58054bc21f0ef1ab9e16c7b24`

**Impact.** Availability of job processing across all users on the AWS backend, and per-request cost to the operator. No secret is returned and no unauthenticated write succeeds.

**Where.** `crates/supervisor/src/worker_api.rs:240` in `attested_job` — CWE-770

**What.** The /v1/worker/\* routes are on the same public function URL with no auth layer (main.rs:360-363). Sink: attested_job at worker_api.rs:240 calls jobs::load before the session is checked. credentials_inner (line 202), sandbox_inner (line 223) and report_inner (line 277) all call it first, and session.open_json, which authenticates the sealed request, runs only after the load. hello_inner loads the job at line 36 before attestation evidence is verified. jobs::load does state.store.get(JOB_PK, id) (jobs.rs:185) and an AES-GCM decryption on a hit. Misses also cost a strongly consistent read, so random job ids work. No rate limit wraps these routes. All jobs share the partition key "job" (jobs.rs:179), so on the AWS backend a flood throttles job state reads and writes for every job, not just one. Impact is availability: in-flight jobs can stall or fail while the flood lasts, and the operator pays per request. I found no data disclosure or forged acceptance, since the checks still run after the load. Open point: the throughput figures for the deployed table are not in the repository.

**Exploit scenario.** An unauthenticated client sends a high rate of POST /v1/worker/credentials or /v1/worker/report with random job_id values. Each request costs a store read on the shared "job" partition key. The flood throttles job state for every running job, so job starts, reports and finishes fail or stall until it stops.

**Preconditions.**

- Network reach to the public function URL, which needs no credentials
- An AWS backend for the partition-throttling effect
- Sustained request volume at the partition's throughput ceiling

**Fix (not verified).** Apply a per-IP or edge throttle to /v1/worker/\* before the store read. Alternatively, move the job-existence lookup after a cheap check that does not depend on the store, so that random job ids cost no read.

**Verification.** 3 of 3 verifiers confirmed the flaw. F48: severity lowered from MEDIUM to LOW by the panel (confirming votes: MEDIUM, LOW, LOW).

**Code.**

```
let (job, _) = jobs::load(state, id).await?.context("unknown job")?;
```

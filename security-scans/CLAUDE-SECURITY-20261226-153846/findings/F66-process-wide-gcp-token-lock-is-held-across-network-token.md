# F66 — Process-wide GCP token lock is held across network token minting, which unauthenticated hello requests can trigger repeatedly

- Severity: LOW
- Confidence: medium
- Category: Uncontrolled Resource Consumption
- Fingerprint: `v3:c86e67c57bb5ee68eee9d5afffdd1a5423b99bc651c43e68b32e2c204af2d692`

**Impact.** While failing mints keep the lock busy, cloud token acquisition for every GCP job in the supervisor stalls, so the operator's other jobs cannot launch or be monitored. The effect is availability only, limited to the duration of the attack.

**Where.** `crates/supervisor/src/jobs.rs:236` in `gcp_token` — CWE-400

**What.** jobs::gcp_token takes the shared state.gcp_tokens lock (a tokio Mutex, state.rs:14 and 48) at line 230 and keeps the guard alive across the await on federation::gcp_token at line 236, which makes outbound calls to Google and the federation endpoints. Failed mints return through ? before the cache insert (lines 237-240), so nothing is cached for failures and every call repeats the mint. The anonymous hello path reaches this at worker_api.rs:51. A caller who repeatedly posts hello for an active GCP job whose funder token minting fails (for example after the funder has withdrawn trust) keeps the process-wide lock held for each failing mint, which serializes all GCP token use for all jobs: cloud_access (jobs.rs:259-262), launches (jobs.rs:445) and the is_alive checks. Open point: the state.http client is built by http_client() (main.rs:387, timeout at main.rs:269-271), but I did not trace every construction; the mint duration in practice is not measured. The attacker cannot make a healthy mint slow, so the trigger needs a funder-side failure.

**Exploit scenario.** With a public job id of an active GCP job whose funder trust is broken, an anonymous client floods hello requests. Each one takes the global lock and attempts a failing mint, so the lock is almost never free, and launches and monitoring for other jobs queue behind it.

**Preconditions.**

- An active GCP-funded job whose funder-side token minting fails
- A public job id, and gcp_attestation configured

**Fix (not verified).** Do not hold the shared lock across the network call. Use a per-job single-flight guard or release the lock before awaiting the mint. Cache failures for a short time, and rate-limit hello per job id.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
let token = federation::gcp_token(state, job.on_behalf(), &job.secret, SCOPE_COMPUTE).await?;
```

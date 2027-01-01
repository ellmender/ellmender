# F56 — A grant revoked during job admission still starts a job that revocation does not stop

- Severity: LOW
- Confidence: medium
- Category: Time-of-check Time-of-use (TOCTOU) Race Condition
- Fingerprint: `v3:6ead27b5b3af292ffdd803c6b7bcfc3b1f1308fc69e59d07c2cfe2433d2a6e4a`

**Impact.** Funder's money and credentials are used after revocation, for up to the job's deadline.

**Where.** `crates/supervisor/src/jobs.rs:408` in `start_inner` — CWE-367

**What.** Revocation (grants.rs:480-488) removes the grant and then calls stop_grant_jobs, which lists only job records already in the store. Admission checks that the grant still exists at jobs.rs:156, then runs check_access (cloud calls), a takedown load, a ledger read, a write_record publication, a ledger update and a GitHub comment before saving the job at line 408. A revocation in that window is missed, and the job runs to its deadline (max_job_minutes, default 180) with the cloud and LLM credentials in its record. The tick (jobs.rs:531-562) and credentials_for (worker_api.rs:174-195) do not check the grant store, so nothing else stops it. Not settled: how long the window is in practice, which only a run could measure.

docs/FUNDER_GUIDE.md:109 could excuse this flaw. The scan took that into account and reports it anyway: No document excuses this gap: the guide promises that revoking a grant stops its jobs, which the race window defeats.

**Preconditions.**

- A beneficiary's mention or starting-point task reaches admission at the same time as a funder's revocation

**Fix (not verified).** Re-check the grant store after the job record is saved, and stop the job if the grant is gone. Also have tick and credentials_for refuse jobs whose grant has been removed.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
anyhow::ensure!(save(state, &job, Expect::Absent).await?, "job id collision");
```

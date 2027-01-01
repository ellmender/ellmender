# F67 — Finishing a job deletes its thread lock without checking the lock is still its own, so a stale finisher can free a newer job's lock

- Severity: LOW
- Confidence: medium
- Category: Race Condition
- Fingerprint: `v3:f8228f007a08d326e7c320350cc217c2b160ecd60aa526ae5632cf724bb299ca`

**Impact.** Concurrent jobs can run on one thread, breaking the one-job-per-thread control, each with its own VMs and LLM and compute spend. Integrity and cost of that thread are affected; no data exposure is shown.

**Where.** `crates/supervisor/src/jobs.rs:723` in `complete_finish` — CWE-362

**What.** Source: a funded beneficiary's mention (on_post, jobs.rs:54-72) or a grant's starting point (start_at, jobs.rs:75-83) admits a new job on the thread by taking the THREAD_PK lock with value "busy" and no owner (jobs.rs:282). Sink: line 723 deletes that key by job.thread_key from a snapshot loaded at jobs.rs:649, with no condition; the store delete is unconditional (store.rs:288-291 DynamoDB DeleteItem, store.rs:189-195 file store). The lead's 'late duplicate finish' does not reach this line: once the record is gone, load at 649 returns None, and finish's update returns None at 640-642, so nothing runs. Only a finisher that loaded the record before the first finisher's delete at 722 can reach 723 after a new admission. Such overlaps occur: finish() still calls complete_finish when finishing is already set (640-643); the periodic tick calls complete_finish for every job with finishing set (tick at jobs.rs:534-535, scheduled at main.rs:421-424 and tasks.rs:99-100); and two concurrent final reports from the job's worker can both pass the update at worker_api.rs:284 before either sets finishing. The claim guards (664-698) stop duplicate ledger and publication writes only; the stale call still performs its remaining GitHub writes (678, 717, 719), so the gap between the first finisher's deletion and the stale call's deletion is about the length of those writes. Not settled: whether a beneficiary can reliably time a mention into that gap. Repeated mentions that receive 'already working' replies make it possible in principle, but I found no way to lengthen the gap on demand. Checked: tick schedule, the claim logic, store delete and put semantics, and that no per-job serialization exists in worker_api.rs or state.rs.

**Exploit scenario.** While a job's finish is still writing to GitHub, a concurrent tick or duplicate final report finishes it first and frees the thread lock. A funded beneficiary mentions the bot again and is admitted with the lock. The stale finisher then deletes the thread lock at line 723, so a third mention can start another job on the same thread while the second one runs.

**Preconditions.** None stated.

**Fix (not verified).** Make the lock owned. Store the job id as the lock value at acquisition (jobs.rs:282) and release only when the stored value still equals this job's id, using a conditional delete or compare-and-delete. Alternatively, release only when this call holds the lock. Consider serializing complete_finish per job.

**Verification.** 2 of 3 verifiers confirmed the flaw.

**Code.**

```
state.store.delete(THREAD_PK, &job.thread_key).await?;
```

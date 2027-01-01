# F14 — Unpublished LLM usage is dropped when the supervisor stops a job at its deadline, so the grant ledger never records it and the grant's LLM cap can be exceeded

- Severity: MEDIUM
- Confidence: medium
- Category: Incorrect Calculation
- Fingerprint: `v3:ef1c03a484dddd4781249c79475529d1c3706a10dbc18eb45fe33012d606a9d9`

**Impact.** LLM spend beyond the grant's hard cap, billed to the funder's own provider account, repeatable across jobs until the grant expires or provider-side limits stop it. This defeats the 'Spend someone else's grant' mitigation in the threat model, which relies on budgets and the public ledger.

**Where.** `crates/supervisor/src/jobs.rs:659` in `complete_finish` — CWE-682

**What.** Untrusted source: the agent's tool calls, steered by the beneficiary's prompt or by content the agent reads. The agent can make LLM turns whose tool calls have no external effect (bash without network, read_file, write_file, GET requests), and can end the job with one bash call that runs past the job deadline (timeout_secs is capped at 3600 and the sandbox sends heartbeats, so the call is not cut off). Dangerous sink: at jobs.rs:659 the settlement for a job the supervisor ends (by_worker false) replaces the worker's usage with the usage in the last published transcript part. LLM spend since that flush exists only in the proxy's memory, and the flush runs only before external effects (tools.rs:170-178, main.rs:274, main.rs:288, journal.rs:195-205). The ledger update that follows adds this understated amount to spent_llm_usd, and pick_grant (jobs.rs:152) and the next job's allowance (jobs.rs:390) use that ledger value, so the same grant funds further jobs. Within a single job the worker's own check (main.rs:222, 0.9 of the allowance, using in-memory usage) limits the overspend, so the excess is per job and repeats. Open points: I did not run anything, so the ordering of tick-driven termination against the proxy's in-flight call is inferred from the code. I did not check the provider-side spending limits the funder sets, which the funder guide names as the real safety net.

**Exploit scenario.** The beneficiary posts a request for a job on a grant. The agent runs many LLM turns that only read files and run local commands, which spends up to about 90 percent of the job's allowance without any flush. Late in the job window it runs bash 'sleep 3600' with timeout_secs 3600 and network false. At the job deadline the supervisor tick stops the job, settles from the last published transcript part, and the ledger records only the earlier spend. The next job on the same grant gets an allowance close to the full remaining budget again. Repeating this spends the funder's provider key well beyond the grant's stated hard cap.

**Preconditions.**

- A funder-issued grant with a beneficiary login that can trigger jobs and still has budget
- The job's tool calls avoid external effects (no network bash, no push, no non-GET GitHub call, no org action), so nothing flushes usage to the transcript
- A bash call with network false and a long timeout_secs that is still running at the job deadline

**Fix (not verified).** Settle a job that the supervisor ends from the worker's own latest usage, or make the worker publish usage on every LLM call (or before each tool call), so that unflushed spend cannot be lost. Also keep the supervisor's deadline stop from trusting a published usage value that can lag the real spend.

**Verification.** 2 of 2 verifiers confirmed the flaw. F14: severity lowered from HIGH to MEDIUM by the panel (confirming votes: MEDIUM, MEDIUM).

**Code.**

```
job.usage = current_usage(state, &gh, &job).await;
```

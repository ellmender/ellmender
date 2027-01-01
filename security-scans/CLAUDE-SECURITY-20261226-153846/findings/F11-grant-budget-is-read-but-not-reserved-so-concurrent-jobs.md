# F11 — Grant budget is read but not reserved, so concurrent jobs each receive the full remaining budget

- Severity: MEDIUM
- Confidence: high
- Category: Race Condition
- Fingerprint: `v3:3954f5dbe9dbd3ebf7167b2cc708c932b7befbf9bab08dd939135c61e0d230a2`

**Impact.** The funder's LLM and cloud spend exceeds the budget it approved, by up to the number of concurrent jobs. The docs claim budgets are capped and recorded in a public ledger, which this path defeats.

**Where.** `crates/supervisor/src/jobs.rs:152` in `pick_grant` — CWE-362 (also CWE-840, CWE-367)

**What.** Source: a beneficiary's mention (webhook.rs:57-83) or a starting-point task. Sink: pick_grant reads spent_llm_usd from the GitHub ledger and returns the remaining amount (lines 150-161). start_inner then sets max_llm_usd: remaining_usd for the job (line 390). Nothing reserves the amount before the job starts. Ledger::update at line 355 only appends the job id, and spent figures are added only at finish (jobs.rs:678-683). The thread lock (jobs.rs:279-284) serialises only one thread. A beneficiary who mentions the bot on N threads at once therefore gets N jobs, each with the full remaining budget and deadline, and the overspend is up to N times the grant. The compute budget has the same gap, since remaining_seconds (line 116-121) uses the same ledger snapshot. I checked for any concurrency cap on jobs and found none. Not settled: the real-time overlap needed, which only a run could show. Also CWE-840: Source: a grant beneficiary's @mention on any thread. Sink: pick_grant computes the remaining budget from the ledger's booked spend (jobs.rs:152) and the job is started with that whole amount as max_llm_usd (jobs.rs:390). Spend is only added to the ledger when the job settles (jobs.rs:678-681), and remaining_seconds (jobs.rs:116-121) also uses booked compute only. The lock at jobs.rs:280-283 allows one job per thread, not per grant, so several jobs on different threads run at once, each with the full remaining budget. I found no in-flight reservation. Open point: I did not check whether other code limits concurrent jobs per grant. Also CWE-367: Input: a beneficiary's @mention. The GitHub webhook is signed (THREAT_MODEL.md:25), and jobs::on_post loads the grants whose beneficiary is the post's author (jobs.rs:60). pick_grant (jobs.rs:145) reads the ledger's booked spend (:151) and sets the usable amount to budget minus booked spend (:152), and the compute seconds from booked compute (:153). Spend is written back only when a job finishes (jobs.rs:678-681, complete_finish). Nothing reserves budget for jobs still running. The one-job-per-thread lock (jobs.rs:280-284) is per thread only. Each job is launched with max_llm_usd set to the remaining amount (jobs.rs:330, :390) and a deadline from the remaining seconds (:321). Each mention runs as its own spawned task (tasks.rs:56), so jobs on different threads that start within the same window each see the same booked spend. Each job's own cap is enforced per job (worker_api.rs:296), so the total can reach roughly N times the grant's budget, for LLM and for compute, where N is the number of concurrently started jobs. The funder pays from their own keys and cloud account. The docs say the budget covers all jobs of the grant (FUNDER_GUIDE.md:14), and the threat model says budgets are capped (THREAT_MODEL.md:25). Open point: I found no concurrency limit in the repository. Any limit set outside the repository (Lambda concurrency, provisioning quotas) is unknown to me.

**Exploit scenario.** A beneficiary opens several threads and mentions the bot in each before any job settles. Each job is given the full remaining budget, so total LLM and compute spend can reach several times the funder's stated maximum.

**Preconditions.**

- A login that is a beneficiary of an active grant
- Concurrent mentions on several threads in public org repositories

**Fix (not verified).** Reserve the job's maximum LLM and compute amount atomically (conditional write on the ledger or state store) before launching VMs, and release any unused part at finish. Alternatively cap concurrent jobs per grant. Also CWE-840: Reserve each job's maximum LLM and compute spend in the ledger when the job starts (subtracting in-flight reservations from the remaining budget), and release the reservation on failure or settle the actual amount. Also CWE-367: Reserve the job's budget in the ledger before it starts, with a conditional update that succeeds only while booked plus reserved spend stays under the budget, and release the reservation when the job finishes or fails. Alternatively serialize job starts per grant with a lock item, as the thread lock already does per thread.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
let usd = g.header.budget.max_llm_usd - ledger.spent_llm_usd;
```

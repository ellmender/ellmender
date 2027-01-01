# F30 — ChatGPT-funded jobs never enforce the LLM budget during the run; only the deadline bounds spend

- Severity: LOW
- Confidence: high
- Category: Allocation of Resources Without Limits or Throttling
- Fingerprint: `v3:296a02eb7d9c29dbb22b8b970dd111d9119a1478d4e2d8897bc22825e6ae3687`

**Impact.** LLM usage continues past the funder's max_llm_usd until the job's deadline, consuming the funder's ChatGPT plan quota beyond the budget they set. This contradicts THREAT_MODEL's 'Budgets are capped'.

**Where.** `crates/worker/src/codex.rs:187` in `run` — CWE-770

**What.** Source: the model's turns, run under Codex CLI for a ChatGPT grant. Sink: codex.run at line 187 starts a Codex session that has no budget argument. Codex::run and session (lines 209-336) never compare usage with the cap. The budget check at main.rs:222-225 (journal.usage.usd(model) > remaining \* 0.9) runs only in the non-Codex loop, and main.rs:204-207 returns early for ChatGPT grants. The supervisor enforces max_llm_usd only when a report arrives (worker_api.rs:296 over_budget, lines 318-326). In the Codex path reports are sent only for organization actions (codex.rs:466-473) and at the end, so the cap is applied after the spend. The only mid-run limit is the deadline (jobs.rs:321, the minimum of max_job_minutes and the compute budget). Not settled: how much ChatGPT quota a job can burn before its deadline, which depends on Codex throughput and plan rate limits.

**Exploit scenario.** A ChatGPT-funded beneficiary's job starts a long investigation with many model turns. No organization action is requested, so no report reaches the supervisor. Codex keeps making calls until the deadline, and the funder's plan absorbs the usage far beyond max_llm_usd.

**Preconditions.**

- The grant is funded with a ChatGPT plan (funder's choice)
- A job runs in that path and makes no organization action, so no report arrives before its end

**Fix (not verified).** Pass the remaining budget and the model into the Codex path, read token usage from Codex's session events as the session runs, and stop the session when usage exceeds the cap. Report to the supervisor on an interval as well as at the end.

**Verification.** 2 of 2 verifiers confirmed the flaw. F30: severity lowered from MEDIUM to LOW by the panel (confirming votes: LOW, LOW).

**Code.**

```
codex.run(kickoff, tokio::time::Instant::now() + left, sup, tb, journal).await
```

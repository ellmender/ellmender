# F23 — The public HTTP function and the tasks function share the account's unreserved Lambda concurrency, so an anonymous flood can starve the tick and webhook processing

- Severity: MEDIUM
- Confidence: medium
- Category: Allocation of Resources Without Limits or Throttling
- Fingerprint: `v3:79f663bddf29211bacc00e56d6149cae56d120bb3fe7437220bac347e513a5df`

**Impact.** Denial of service for the supervisor's job processing and webhook handling, plus unbounded invocation cost for the operator while the flood lasts.

**Where.** `deploy/terraform/modules/supervisor-aws/main.tf:241` in `aws_lambda_function.http` — CWE-770

**What.** Untrusted source: any anonymous internet client sending requests to the function URL (authorization_type NONE at lines 258-263, public invoke permissions at lines 266-280). Dangerous sink: line 241 leaves the http function unreserved by default (var.http_reserved_concurrency defaults to null, variables.tf lines 31-38), and the tasks function (lines 215-229) has no reservation at all, so both draw from one regional pool. Tick and async task invocations have retry count 0 (lines 250-254 and 317-319), so throttled ticks and webhook tasks are dropped rather than retried. Not settled: the request volume needed, and the account's concurrency quota. I could not measure either from the repository.

docs/THREAT_MODEL.md:29 could excuse this flaw. The scan took that into account and reports it anyway: It says floods are answered by rate limits, but those run inside the invoked function and do not stop it from taking the account's concurrency, so this flaw is not covered.

**Exploit scenario.** An anonymous attacker sends a sustained high-rate flood of unsigned POST requests to /webhook or any other route of the function URL. Concurrency is exhausted, the tick and the async tasks are throttled, and deadlines, liveness checks, spot resumption and webhook processing stop until the flood ends.

**Preconditions.**

- Sustained high request volume from the attacker
- Default null reservation, with the account's concurrency quota shared between the two functions

**Fix (not verified).** Reserve concurrency for the tasks function so the tick always has capacity. Set a cap on the http function where the account quota allows it, and put rate limiting in front of the function URL (for example AWS WAF or an API gateway in front).

**Verification.** 3 of 3 verifiers confirmed the flaw.

**Code.**

```
reserved_concurrent_executions = var.http_reserved_concurrency
```

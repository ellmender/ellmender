# F52 — Listing grants reads every stored grant on each request, with no rate limit

- Severity: LOW
- Confidence: medium
- Category: Allocation of Resources Without Limits or Throttling
- Fingerprint: `v3:d19e51eecad812f20c25d6355cde94ceb03ad256266155d369972d8ad9d0917f`

**Impact.** Operator storage cost and latency, which grows with the number of grants. Availability is affected only at large grant counts; the bound depends on grant volume, which is not visible in the repository.

**Where.** `crates/supervisor/src/grants.rs:144` in `select` — CWE-770

**What.** Untrusted source: any signed-in account can call GET /v1/grants repeatedly for the 8-hour life of its session. Sink: list calls by_funder, which calls select (grants.rs:137-145), and select loads every item of the grant partition with store.query before filtering by funder (the filter is at grants.rs:152). On the GCS backend store.query issues one object GET per grant, sequentially (store.rs:489-500). Only the sign-in and POST /v1/grants paths are rate-limited (main.rs:345, signin.rs:160); GET /v1/grants is not (grants.rs:448-467). The same scan serves beneficiary lookups on every mention (jobs.rs:60).

**Exploit scenario.** An attacker signs in once and repeatedly calls GET /v1/grants, each call costing one storage read per stored grant, which grows the storage bill and slows webhook processing for everyone.

**Preconditions.**

- A signed-in GitHub account
- A substantial number of stored grants for the impact to matter

**Fix (not verified).** Index grants by funder id, rate-limit GET /v1/grants per session, or cache the listing.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
for (id, item) in self.store.query(PK).await? {
```

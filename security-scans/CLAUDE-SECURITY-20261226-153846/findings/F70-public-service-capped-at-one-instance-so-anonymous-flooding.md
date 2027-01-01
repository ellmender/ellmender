# F70 — Public service capped at one instance, so anonymous flooding can delay grant revocations, sign-ins and webhooks

- Severity: LOW
- Confidence: low
- Category: Uncontrolled Resource Consumption
- Fingerprint: `v3:73c15646ca733946388fa72f1b2d8480f0788b519ae0791f81d91dd472a94bbf`

**Impact.** Availability of grant revocation and sign-in for funders, and delayed handling of webhooks; no confidentiality or integrity effect.

**Where.** `deploy/terraform/ellmender/main.tf:86` in `module "supervisor"` — CWE-400

**What.** Anonymous internet clients reach the public http service (supervisor-gcp main.tf:308, invoker_iam_disabled = true), and the operator sets its ceiling to one instance with concurrency 1 (supervisor-gcp main.tf:314 and 318). A sustained stream of requests from one client can keep the only instance busy, so revocations, sign-ins and webhooks queue or time out. THREAT_MODEL.md says revocations are not rate limited at all and sign-ins only per IP. Unsettled step: I could not test how Cloud Run queues or rejects under such load; GitHub webhook deliveries have a catch-up redelivery, which limits the webhook effect.

**Exploit scenario.** An anonymous attacker floods the single instance with cheap requests (for example POST /v1/grants with 64 KiB bodies, or sign-in attempts from many addresses). A funder trying to revoke a grant to stop spending gets timeouts or stalled responses until the flood stops.

**Preconditions.**

- Anonymous network access to the public service
- Operator keeps the one-instance ceiling

**Fix (not verified).** Raise http_max_instances (the module default is 4) and document the trade-off, or add a separate, rate-limit-exempt path for revocations as the threat model suggests. Consider a budget alert and a platform-level rate limit in front of the service.

**Verification.** 2 of 3 verifiers confirmed the flaw.

**Code.**

```
http_max_instances  = 1
```

# F50 — Anonymous sign-in is limited only per source address, so distributed sources get unlimited store writes and GitHub token-exchange calls

- Severity: LOW
- Confidence: medium
- Category: Allocation of Resources Without Limits or Throttling
- Fingerprint: `v3:1a60e0a2272634b15e9d29f4d455bd2192e94263624ef169cd4c269f933fea21`

**Where.** `crates/supervisor/src/signin.rs:160` in `create` — CWE-770 (also CWE-799)

**Also reached at.** Each finding below can have a fix and preconditions of its own, and nothing has checked them against this finding's. The flaw can affect you if the preconditions of any one of them fit you.

- F124 — `crates/supervisor/src/grants.rs:266` — CWE-307, LOW: Per-address sign-in limit is bypassed by rotating within an IPv6 prefix, leaving unlimited outbound GitHub token exchanges
    - Preconditions: none stated

**What.** Untrusted source: any unauthenticated HTTP client (POST /v1/session, main.rs:344, no auth, body limit at main.rs:347) can send requests from many addresses. Sink: the per-IP counter is incremented on every request, before the empty-field check (signin.rs:164) and before the outbound call to GitHub's token endpoint (signin.rs:165 -> signin.rs:89-104, which posts the OAuth client secret with the supplied code). The ordering claim in the sheet is accurate, but it is not the flaw: axum's Json extractor (signin.rs:150) already rejects malformed bodies, and a well-formed body costs the same as an empty one, so moving validation earlier does not reduce what an attacker can do. The flaw is that the only ceiling is per address (grants.rs:264-266, PER_IP=10) with no global cap for sign-in (signin.rs:159, docs/THREAT_MODEL.md:28 documents this per-IP-only choice). On Cloud Run the address is the rightmost X-Forwarded-For entry (grants.rs:229-241, deploy/terraform/modules/supervisor-gcp/main.tf:292 sets ELLMENDER_TRUSTED_PROXY_HOPS=1), so each IPv6 address is a separate bucket and a client with a prefix has effectively no limit. Each random non-empty code costs one store write (grants.rs:270-272, counted even when over the limit) and one outbound POST to GitHub with the app's secret (signin.rs:90-104). Not verified: whether GitHub throttles the OAuth app's token endpoint in a way that would block legitimate sign-ins (that would raise severity), and the supervisor's cost per request on the deployed backends. Impact is limited to sign-in availability and operator cost: existing sessions and grants are unaffected. Also CWE-799: Source: the client's source address, which is the key of the sign-in counter: the TCP peer on the local and Cloud Run servers, the rightmost X-Forwarded-For entry that Google's front end appends when ELLMENDER_TRUSTED_PROXY_HOPS=1, or the function URL's sourceIp on Lambda. Sink: signin.rs:160 refuses every POST /v1/session from that address once it has made more than 10 requests in the hour, and the count is taken before the code is checked (signin.rs:163-168), so any well-formed body counts. Every client that shares a public address (NAT, CGNAT, office, VPN exit) shares that bucket, so a co-tenant can keep a funder from signing in for as long as they keep up the request rate. Signing in is the only way to revoke a grant once the funder's 8-hour session has lapsed (grants.rs:470-473), which is the threat the comment at signin.rs:159 says the per-address design avoids. The same address also shares the grant-submission counter (grants.rs:282), but only after a session, so that attacker needs a GitHub login. Not settled: whether a victim shares a public address with the attacker, which needs adjacent network reach, and how often a funder's session has lapsed. Settlement of the sheet's lead: the 'unknown' branch of client_ip (grants.rs:253) is not reached in the shipped configurations, because the function URL always carries a sourceIp (the project's own contract test builds such events, scripts/lambda-contract-test.sh:29) and serve() always attaches ConnectInfo (main.rs:434). It is reached only if lambda_http attaches no ApiGatewayV2 context to function-URL events, which I could not check from the scan root; that point is carried as a lead.

**Preconditions.** None stated.

**Fix (not verified).** Add an operator-set global ceiling for sign-in that does not depend on the attacker's address (or cap outbound token exchanges per hour), and key IPv6 limits by /64 or /56 rather than the full address. Consider rejecting empty fields before the counter write.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
if rate_limited_by_ip(&state, "session", &ip).await.map_err(unavailable)? {
```

**Merged into this finding.**

- Per-address sign-in limit is bypassed by rotating within an IPv6 prefix, leaving unlimited outbound GitHub token exchanges (LOW, CWE-307), `crates/supervisor/src/grants.rs:266`
  - Fingerprint: `v3:96675b084e083058733f1840efe1613ea16a42c746cc496b7d16fc5852d08ce5`

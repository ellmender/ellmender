# F7 — One signed-in account can exhaust the global grant-submission limit and block every funder from submitting grants

- Severity: MEDIUM
- Confidence: high
- Category: Improper Restriction of Excessive Authentication Attempts
- Fingerprint: `v3:aaad4b7b97f9d9002c852249f6b9c0fb8f6aa5469604cae3ce04f2a277ba56d9`

**Impact.** Availability of new grant submissions for all funders, repeatable on demand. Existing grants and running jobs continue.

**Where.** `crates/supervisor/src/grants.rs:260` in `rate_limited` — CWE-799 (also CWE-770)

**What.** Untrusted source: any GitHub account can complete the OAuth sign-in (the only limit is per IP) and then call POST /v1/grants with that session. Sink: rate_limited increments one shared counter grant#hour#all on every submission and rejects every submission once it exceeds GLOBAL=200 in the current hour (grants.rs:258-260). The increment happens before the envelope is checked, so a junk envelope that fails decryption still spends a slot at no cost. Checked: create (grants.rs:275-293) requires a session first, so the attacker needs one GitHub account and one sign-in, and the session lasts 8 hours (signin.rs:28). No other path resets or bypasses the global counter. For the rest of each hour no funder can submit a grant, and the attacker can repeat this every hour. Existing grants and jobs are unaffected. Also CWE-770: Untrusted source: any HTTP client that holds a session token, obtained by signing in with any GitHub account (signin.rs:163-166 checks no membership or allowlist; identify returns only id and login), posts to POST /v1/grants. Sink: the global counter 'grant#&lt;hour>#all' is incremented on every call and compared to GLOBAL=200. grants.rs:259 computes the per-IP count and grants.rs:260 always evaluates the global count, and count() (grants.rs:270-272) increments before comparing, so requests already over the per-IP limit still add to the global total. The global check is therefore shared by all funders and one account can consume it. Requests with a garbage envelope count too, because accept() (grants.rs:289) runs only after the limit check. Once the total exceeds 200 in an hour, every grant POST from every funder returns 429 (grants.rs:286-287) until the hour key rolls over, and the attacker can repeat this every hour with about 201 cheap requests. On GCS the same global object is written on every grant request, so write contention also produces 503s. Checked: no other gate between route and handler except the 64 KiB body limit (main.rs:347); the session check (grants.rs:281) requires only a valid sign-in. The threat model row 'Flood /v1/grants' (docs/THREAT_MODEL.md:29) claims the global limit is a mitigation and does not address this use of it. Not verified: how often legitimate funders submit, which sets how visible the outage is.

**Exploit scenario.** An attacker signs in with a free GitHub account and sends 200 POST /v1/grants requests with junk envelopes within one hour. Every other funder gets HTTP 429 until the hour rolls over, and the attacker repeats this indefinitely.

**Preconditions.**

- A GitHub account that can complete the OAuth sign-in; no organization membership is checked

**Fix (not verified).** Limit per funder (the session GitHub id) instead of globally, or count only requests that pass decryption and validation. If a global ceiling is kept, size it so one account cannot reach it, and do not let rejected junk requests consume it. Also CWE-770: Do not let rejected or invalid requests consume the shared quota: count per funder id (the session's GitHub id) for the global cap, or cap per funder and count only accepted submissions. Keep the global limit from being exhausted by one account, as the sign-in comment at signin.rs:159 intends. Bring the global counter off the single hot object (GCS) or shard it.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
Ok(count(state, kind, "all").await? > GLOBAL || mine)
```

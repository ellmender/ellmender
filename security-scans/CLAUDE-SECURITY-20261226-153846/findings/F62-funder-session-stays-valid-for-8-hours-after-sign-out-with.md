# F62 — Funder session stays valid for 8 hours after sign-out, with no server-side revocation

- Severity: LOW
- Confidence: medium
- Category: Insufficient Session Expiration
- Fingerprint: `v3:ee09ea154e1db923e8a28d376b9b0b791303254cb89ad64bd138cd49e5491cb1`

**Impact.** Integrity and availability of the funder's grants for up to 8 hours after sign-out, plus grants submitted under the funder's identity. No stored secrets are released, since grant summaries omit the secret (grants.rs:437-445).

**Where.** `crates/supervisor/src/signin.rs:55` in `Session::open` — CWE-613

**What.** Untrusted input is any copy of a funder's session token; the browser keeps it in sessionStorage (site/signin.js:39). The sink is Session::open, which accepts any supervisor-sealed token until expires_at, with the 8-hour lifetime set at signin.rs:28 and no revocation state or logout route (main.rs:344 is the only /v1/session route). Sign-out only removes the local copy (site/signin.js:40, site/app.js:201-204), so a copy taken before sign-out works until expiry. Open point: how an attacker gets a copy. Checked: CSP script-src 'self' (site/index.html:9) blocks third-party scripts, and site/\*.js has no innerHTML or eval sinks. A copy therefore needs script on the funding origin (THREAT_MODEL row 27 notes other pages there), a malicious browser extension, or local access to the browser. Docs state the 8-hour lifetime (docs/ARCHITECTURE.md:282, docs/THREAT_MODEL.md:27), so the owner may accept the residual window; I still rate it as a weakness because the Sign out control does not end the credential. Rated LOW: local or browser precondition and a bounded window on the scanned commit.

**Exploit scenario.** A copy of a funder's session token is taken from the open tab. The funder then clicks Sign out, believing access has ended. Until the 8-hour expiry the holder can call GET /v1/grants to list that funder's grants (grants.rs:448-449), revoke them with DELETE /v1/grants/{id} (grants.rs:480-484, gated by may_revoke at grants.rs:470-472), which stops jobs those grants pay for, and submit new grants bound to the funder's GitHub id (grants.rs:281, 343), which THREAT_MODEL row 27 says can use the funder's trust relationships.

**Preconditions.**

- A funder has signed in and a copy of the session token exists (script on the funding origin, a browser extension, or local access to the tab)
- The holder uses the copy before its 8-hour expiry, including after the funder clicks Sign out

**Fix (not verified).** Keep server-side session state (for example a revocation or sign-out record in the store checked by Session::open), or make the sign-out control say that it does not end the session. Shorten SESSION_SECS if the long lifetime is not needed.

**Verification.** 2 of 3 verifiers confirmed the flaw.

**Code.**

```
(session.expires_at > now_unix()).then_some(session)
```

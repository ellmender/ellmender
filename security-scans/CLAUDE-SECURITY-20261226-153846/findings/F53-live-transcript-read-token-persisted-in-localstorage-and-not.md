# F53 — Live-transcript read token persisted in localStorage and not cleared by sign-out or revocation

- Severity: LOW
- Confidence: medium
- Category: Insecure Storage of Sensitive Information
- Fingerprint: `v3:ebdc932d3221ec6d47d146cf4355201d6e8126da1d047c099e9958b67f6bfec5`

**Impact.** Confidentiality of live transcripts for the grant's jobs, before or in addition to publication, for the grant's whole lifetime.

**Where.** `site/app.js:365` in `form submit listener (anonymous async handler)` — CWE-922

**What.** Source: the server issues a random bearer live_token in the POST /v1/grants response (grants.rs:401-403). Sink: line 365 stores it with localStorage.setItem, which survives tab and browser restarts. Sign-out (app.js:201-204, which calls endSession at signin.js:40) clears only sessionStorage, and revoke (app.js:223-234) does not remove the entry. The token authorizes POST /v1/grants/:id/live (grants.rs:509-521), which returns read-only downscoped tokens for the funder's live-transcript bucket (live.rs restricts to objectViewer; the bucket is private). The token stays valid until the grant ends, which is at most 90 days (envelope.rs MAX_VALIDITY_SECS). Not verified: whether live transcripts ever contain content not published later.

**Exploit scenario.** Someone who later gets read access to the funder's browser profile (shared or stolen machine, or malware) reads the funder's grant token from localStorage and uses the live endpoint to read the grant's live transcripts until the grant expires.

**Preconditions.**

- Local access to the funder's browser profile (no remote path from the page itself).
- Grant still active.

**Fix (not verified).** Keep the live token in sessionStorage, or remove it on sign-out and on revoke, and shorten its server-side lifetime.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
if (res.live_token) localStorage.setItem(liveKey(res.grant_id), res.live_token);
```

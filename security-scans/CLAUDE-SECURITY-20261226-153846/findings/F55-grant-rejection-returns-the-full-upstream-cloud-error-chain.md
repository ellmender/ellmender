# F55 — Grant rejection returns the full upstream cloud error chain to the submitter

- Severity: LOW
- Confidence: medium
- Category: Generation of Error Message Containing Sensitive Information
- Fingerprint: `v3:4420977fa18f3c63591dc9db8fcb2b2bf765f74b8d97b6219f836501b9c3866e`

**Impact.** Information disclosure about third-party cloud resources: existence and configuration signals. No credentials, no grant contents and no integrity or availability impact.

**Where.** `crates/supervisor/src/grants.rs:291` in `create` — CWE-209

**What.** Source: POST /v1/grants accepts any GitHub account that completes sign-in (signin.rs has no allow-list), and the envelope's aws_role.role_arn, gcp.federation.provider and service_account are checked only for shape (policy.rs:390-396, 424-428). accept() calls federation::aws_credentials and gcp_token before storing (grants.rs:367-368), so cloud errors surface as the rejection. Sink: grants.rs:291 returns format!("{e:#}") to the HTTP client. The chain contains upstream text: federation.rs:87 (AWS STS error code and message, up to 300 chars), sigv4.rs:165 (AWS body, truncated to 600 chars), federation.rs:153 and 168 (Google STS and IAM response bodies, not truncated). I checked that the code's own strings include no token or key; the content is whatever the cloud returns. I did not run a live call, so I could not confirm the exact text for nonexistent or unauthorized resources. The disclosed material is mainly existence and permission signals about third-party roles, pools and service accounts, and the supervisor's own identity, which /v1/policy already publishes. Credentials and funder data are not included. Severity is LOW because the gain is small.

**Exploit scenario.** A GitHub account holder signs in on the funding page, then submits envelopes that name IAM roles, workload identity pool providers or service accounts in other organizations' cloud accounts. Each rejection returns the cloud's own error text, from which the attacker learns which resources exist, what permission is missing, or which audience a pool expects.

**Preconditions.**

- A GitHub account (any user can sign in)
- An envelope the supervisor can decrypt, which any client can build from the published supervisor key
- Supervisor configured with federation so that the aws_role or gcp.federation paths are reached

**Fix (not verified).** Return a fixed message to the submitter for failures in the cloud-credential step, such as "could not use the cloud access you gave: check the role or pool". Keep the detail in the server log, as line 290 already does.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
(StatusCode::BAD_REQUEST, format!("{e:#}"))
```

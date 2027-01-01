# F38 — Header kid echoed unescaped into the grant-rejection log line

- Severity: LOW
- Confidence: high
- Category: Improper Encoding or Escaping of Output
- Fingerprint: `v3:23df1ea045af0595c41bc37e5481dd3b0130d191447292ea09395e5739f8cd33`

**Impact.** Forged or fake operator log lines in the supervisor's log stream (CloudWatch or stdout). Integrity of operational logs only; no stored state or credentials are touched.

**Where.** `crates/core/src/envelope.rs:174` in `SupervisorKey::open` — CWE-117

**What.** Source: header.kid is read from the base64url-decoded envelope header, which the caller fully controls. The header is not authenticated at this point: the kid comparison at envelope.rs:173 runs before AEAD decryption at envelope.rs:191, and anyone can seal an envelope with the public key published at site/supervisor-key.json, so the caller can put any string in kid. Sink: the bail! at envelope.rs:174 formats the kid with Display (no escaping). A JSON &bsol;n escape in kid decodes to a real newline. That error is returned to accept(), mapped at grants.rs:289-292, and logged by tracing::info!("grant rejected: {e:#}") at grants.rs:290. The subscriber is the plain-text tracing_subscriber::fmt() layer (main.rs:136-140), with no JSON encoding, so the newline reaches the log stream and the injected text starts its own log line. Points 3 and 4 are settled: the route needs a session (Session::require, grants.rs:281), and sign-in accepts any GitHub account (signin.rs:147-175, no organization check), with 10 submissions per IP per hour (grants.rs:264-266). That is a cheap precondition, not a privilege the public cannot get, and the impact is limited to the integrity of operator logs. I did not read the tracing-subscriber crate source, which is outside the scan root; the raw-newline output relies on that crate's default message formatting, which I am treating as known behaviour.

**Exploit scenario.** A user who has signed in with any GitHub account POSTs /v1/grants with an envelope whose base64url header is JSON {"v":1,"kid":"x&bsol;n&lt;forged log text>", ...}. The kid check fails and the info line 'grant rejected: envelope was encrypted to key x' is followed by the forged text on its own line in the supervisor log. Up to 10 such requests per IP per hour.

**Preconditions.**

- A GitHub account that can complete the sign-in flow (any GitHub user, no organization check)
- Grant submissions are limited to 10 per IP per hour (grants.rs:264-266), which bounds the volume of forged lines

**Fix (not verified).** Do not echo unvalidated header fields into error text. Validate kid as hex of the expected length before comparing it, or format it with {:?} so control characters are escaped. Do the same for any other header field that appears in a bail! message on this path.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
bail!("envelope was encrypted to key {} but this supervisor holds {}", header.kid, self.kid());
```

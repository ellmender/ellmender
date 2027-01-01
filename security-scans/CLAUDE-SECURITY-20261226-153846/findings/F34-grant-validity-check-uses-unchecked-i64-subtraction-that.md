# F34 — Grant validity check uses unchecked i64 subtraction that wraps in release builds, letting a grant outlive the 90-day maximum

- Severity: LOW
- Confidence: high
- Category: Integer Overflow or Wraparound
- Fingerprint: `v3:68186f3f616b54c279db10e6f7d584c0944b656e8beb800ea9269f2485e309c8`

**Impact.** The 90-day validity bound is bypassed for the funder's own grant, so their credentials stay in the supervisor's store beyond the documented lifetime. The budget still caps spending, and no other funder is affected.

**Where.** `crates/core/src/envelope.rs:281` in `Opened::check` — CWE-190

**What.** Untrusted source: the header of a grant envelope, which anyone can seal with the public key. Sink: the expression h.expires_at minus h.created_at is i64 arithmetic with no checked operation (envelope.rs:281). Root Cargo.toml sets no \[profile.release] overflow-checks (its only profile is the dev one at line 44), so release builds wrap. With created_at = i64::MIN and expires_at = i64::MAX the difference is 2^64-1, which wraps to -1; -1 is not greater than MAX_VALIDITY_SECS, so the check passes. The other bounds in check() do not stop it (created_at > now+300 is false for a very negative value, and expires_at &lt;= now is false for a very large one). The grant is then stored with exp = i64::MAX (grants.rs:113), so expiry never removes it. Not verified by running the build.

**Exploit scenario.** A signed-in funder seals a grant with created_at at i64::MIN and expires_at at i64::MAX. It is accepted, and its credentials stay in the store until the budget is spent or it is revoked.

**Preconditions.**

- Any signed-in funder
- A release build (the default profile)

**Fix (not verified).** Use checked_sub, or i128 arithmetic, and reject created_at below a sane lower bound (for example below zero) before comparing the validity period.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
if h.expires_at - h.created_at > MAX_VALIDITY_SECS {
```

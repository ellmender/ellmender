# F47 — Anonymous DELETE /v1/grants/:id returns backend store error text in the 500 response

- Severity: LOW
- Confidence: medium
- Category: Generation of Error Message Containing Sensitive Information
- Fingerprint: `v3:570f43d6fdffbc6edaca462e39f873a101b72f9149cd8a58c99e01616094be4f`

**Impact.** Disclosure of internal infrastructure identifiers (storage bucket name, DynamoDB error details, backend error descriptions) to unauthenticated network callers. Bounded to deployment identifiers and error text; no secret is exposed by this path.

**Where.** `crates/supervisor/src/grants.rs:481` in `revoke` — CWE-209

**What.** Untrusted source: the :id path segment of an anonymous request. main.rs:346 mounts DELETE /v1/grants/:id in grant_api with no auth layer (only CORS, body limit and client-IP layers, main.rs:342-349). revoke takes the id unvalidated and calls state.grants().get(&amp;id) at grants.rs:482 before may_revoke (grants.rs:484), so the lookup and its error path are reached by anyone. Sink: the internal closure at grants.rs:481 formats the store error into the response body. Store errors carry backend text: GcsStore::read uses error_for_status()? (store.rs:385), whose reqwest error includes the storage URL with the bucket name; DynamoStore::get propagates AwsError whose Display is kind: message (aws.rs:67-73, store.rs:255-257). Authorization itself holds: Session::of checks a sealed token and its expiry (signin.rs:53-64), and removal (grants.rs:487) happens only after may_revoke. Not verified: I did not run anything, so the exact backend text for an oversize id is inferred from the backends' key and object-name limits (DynamoDB sort key 1024 bytes; GCS object names built from hex of the id at store.rs:358-359), and I assume reqwest's Display includes the URL.

**Exploit scenario.** An anonymous client sends DELETE /v1/grants/ with an id longer than the backend's key or object-name limit. The backend rejects the lookup and the 500 body contains the backend's error text, which names the state bucket's storage URL or the DynamoDB error kind and message. The attacker repeats this to map backend error messages and infrastructure names without any credential. No grant data or credential appears in the response.

**Preconditions.**

- Network reach to the supervisor HTTP endpoint (no authentication needed)
- The id must make the backend reject the lookup (e.g. over a key or object-name size limit), which the caller controls

**Fix (not verified).** Return a fixed message for store failures, as live (grants.rs:509-513) and list (grants.rs:450-453) already do, and log the error chain with tracing. Reserve client-visible detail for deliberate client errors.

**Verification.** 3 of 3 verifiers confirmed the flaw. F47: severity lowered from MEDIUM to LOW by the panel (confirming votes: MEDIUM, LOW, LOW).

**Code.**

```
let internal = |e: anyhow::Error| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}"));
```

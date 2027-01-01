# F44 — Unauthenticated live route logs its raw URL id, which can carry newlines, when the store lookup fails

- Severity: LOW
- Confidence: medium
- Category: Improper Encoding or Escaping of Output
- Fingerprint: `v3:1685afb18c8ca59e76a7b7023631a5ed4f94226cf68686fc9d1ea4c4b7ac5959`

**Impact.** Unlimited unauthenticated forging of supervisor log lines. Integrity of operational logs only; no data is disclosed and no state is changed.

**Where.** `crates/supervisor/src/grants.rs:511` in `live` — CWE-117

**What.** Source: the :id path parameter of POST /v1/grants/:id/live, which axum's Path extractor percent-decodes, so %0A becomes a newline. The route has no session check and no rate limit (main.rs:352-354 live_api is merged with no auth or rate-limit layer). The id reaches state.grants().get(&amp;id) at grants.rs:514 before any token check. A store failure is mapped through the unavailable closure, which logs grant = %id at grants.rs:511 with Display formatting, so the raw id is written to the log. Store failures can be provoked: in the deployed backends (DynamoStore when a table is configured, main.rs:484; GcsStore when a bucket is configured, main.rs:390), the store call goes through aws.rs:69-72, which turns a non-2xx response into Err, and DynamoDB rejects a sort key over 1024 bytes (AWS documented limit, not visible in this repository). So an id of more than 1024 bytes that contains a newline fails the GetItem and is logged. I did not verify the GCS object-name limit, so the GCS behaviour is assumed to be similar. The impact is limited to the integrity of log lines. Points 3 and 4 are settled; the open part is the backend's behaviour on long keys, which is external to the repository.

**Exploit scenario.** An unauthenticated client sends POST /v1/grants/&lt;id of more than 1024 bytes that contains %0A followed by forged text>/live. DynamoDB rejects the key, the store error is returned, and the warn line writes the forged text as a separate log line. The request can be repeated without limit.

**Preconditions.**

- Deployed with the DynamoDB or GCS store (the production configuration selected in main.rs:390 and main.rs:484, not the local file fallback)
- A path id longer than the backend's key limit (1024 bytes for a DynamoDB sort key), which the attacker controls

**Fix (not verified).** Reject a grant id that is not 16 to 64 hex characters before any store lookup, as envelope.rs:291 already requires for grant ids. Also log the id with {:?} so control characters are escaped.

**Verification.** 2 of 3 verifiers confirmed the flaw. F44: severity lowered from MEDIUM to LOW by the panel (confirming votes: LOW, LOW).

**Code.**

```
tracing::warn!(grant = %id, "live transcripts: {e:#}");
```

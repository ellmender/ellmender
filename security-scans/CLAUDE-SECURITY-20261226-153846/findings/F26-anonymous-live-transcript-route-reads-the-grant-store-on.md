# F26 — Anonymous live-transcript route reads the grant store on every request with no throttle, concentrated on one DynamoDB partition key

- Severity: MEDIUM
- Confidence: medium
- Category: Allocation of Resources Without Limits or Throttling
- Fingerprint: `v3:c9085343efcc9e7155baefa40cca626643b80d21f0fae44d1a9843b4840074e5`

**Impact.** Availability of grant handling and of mention-funded work on the AWS deployment while the flood lasts, plus per-request cost to the operator. No data is exposed and no integrity is affected.

**Where.** `crates/supervisor/src/grants.rs:514` in `live` — CWE-770

**What.** Source: an anonymous POST to /v1/grants/{id}/live. The route is in its own router (main.rs:352-354) with no session check, and its only layer is CORS. CORS is not an access control, so any non-browser client can call it. The Lambda function URL is authorization_type NONE (deploy/terraform/modules/supervisor-aws/main.tf) and Cloud Run ingress is INGRESS_TRAFFIC_ALL (deploy/terraform/modules/supervisor-gcp/main.tf:307). Sink: grants.rs:514 calls state.grants().get(&amp;id) before the bearer-token check at line 516. A miss costs one ConsistentRead GetItem (store.rs:256). A hit also costs an envelope decryption (grants.rs:86, envelope.rs:166) and a JSON parse. No rate limiter wraps this route: rate_limited is used only for grant creation (grants.rs:282) and rate_limited_by_ip only for sessions (signin.rs:160). No WAF, Cloud Armor or usage plan appears in the terraform, and reserved concurrency for the http function defaults to null (variables.tf:31-38), so the function can scale to the account limit. The lead's partition claim is confirmed in code: every grant item uses the constant partition key "grant" (grants.rs:30, store.rs:251-252), and for_beneficiary is a full-partition query (grants.rs:131-133) that every @mention runs (jobs.rs:60). On the AWS backend, sustained anonymous reads therefore hit one partition-key throughput ceiling, which can throttle grant creation, listing and the mention lookup. On the GCS backend (main.rs:389-391) the missing throttle still applies but the single-partition concentration does not. Open point: I did not verify the deployed table's throughput numbers or the attack volume needed; the code does not show them. A successful token-gated read returns only a read-only, bucket-scoped token (live.rs:87-118), so I found no confidentiality impact.

**Exploit scenario.** An unauthenticated client sends a high rate of POST /v1/grants/&lt;any id>/live with no bearer token, with random or known grant ids. Each request costs the service a strongly consistent DynamoDB read on the shared "grant" partition key, and each existing grant also costs an envelope decryption. Once the partition is throttled, grant submission, grant listing and the lookup that every @mention uses to find a beneficiary's grants fail for everyone while the flood lasts. Each request is also billed to the operator under pay-per-request.

**Preconditions.**

- Network reach to the public function URL or Cloud Run service, which needs no credentials
- No edge rate limit or WAF in the deployment (none is defined in the repository)
- Sustained request volume on the order of the partition's throughput ceiling for the impact on the AWS backend; the GCS backend still lacks a throttle but does not share a single partition

**Fix (not verified).** Throttle anonymous reads with the existing per-IP counter pattern (grants.rs:264-273) or an edge rate limit before the store read. Also consider a bounded concurrency for the public function, and spread grant items across partition keys (for example a hash-derived pk) so one key does not carry every grant read.

**Verification.** 2 of 3 verifiers confirmed the flaw.

**Code.**

```
let grant = state.grants().get(&id).await.map_err(unavailable)?;
```

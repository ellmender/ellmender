# F28 — Attacker-chosen COSE payload is decoded into a generic tree before the root pin and signature checks

- Severity: MEDIUM
- Confidence: medium
- Category: Uncontrolled Resource Consumption
- Fingerprint: `v3:38fab9b23269821223999722196839f97b8d0ae08a00d8ea3918e22d497aaabb`

**Impact.** Availability of the public supervisor HTTP role during the attestation window. No confidentiality or integrity effect is shown.

**Where.** `crates/core/src/attest.rs:115` in `verify_nitrotpm_document` — CWE-400

**What.** Source: the same unauthenticated POST /v1/worker/hello route. Sink: the payload, the largest attacker-controlled part of the document, is decoded into a generic Value tree at line 115. That happens before the root pin (line 136), the certificate chain checks and the COSE signature check (line 168). Settled: the payload bytes are attacker-controlled and this decode has no size or depth limit. The payload is likely the main source of the memory cost, because it can hold large nested maps and arrays. Open: whether ciborium allocates declared lengths up front; that code is in the dependency, outside the scan root, and I did not read it.

docs/THREAT_MODEL.md:29 could excuse this flaw. The scan took that into account and reports it anyway: The threat model's flood defences name only /v1/grants, so it does not excuse the unauthenticated worker route.

**Exploit scenario.** The attacker sends a hello request whose payload is a large nested CBOR structure of one-byte items, with a certificate field that fails later. The decode at line 115 builds a Value tree proportional to the payload before the request fails at the root pin or the signature. Repeating the request for an open job repeats the cost.

**Preconditions.**

- An AWS deployment with aws_attestation configured (config.rs:116)
- A job on AWS compute that has not yet attested, with its public job id (jobs.rs:316, 354)
- Network reach to the public function URL with no authentication (supervisor-aws main.tf:260)

**Fix (not verified).** Bound the payload size before decoding, and decode it into a typed structure with the fields that are actually read (digest, timestamp, certificate, cabundle, nonce, user_data, nitrotpm_pcrs), rejecting unknown or oversized values, instead of a generic Value.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
let payload_v: Value = ciborium::from_reader(&payload[..])?;
```

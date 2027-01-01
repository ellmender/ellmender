# F17 — Shipped worker never pins its supervisor, so a funder can point an attested worker at a server of their own choosing

- Severity: MEDIUM
- Confidence: medium
- Category: Origin Validation Error
- Fingerprint: `v3:2d13df5114156cf2c752bcfd9eb125cba390f8f85e1a65a0c8607a4643d823e7`

**Impact.** Funder-run jobs escape the public audit record and the published transcript, and the funder chooses the model and prompt, contrary to the threat model. The funder also receives the worker's reports. Org credentials are not exposed through this path. Worst reasonable case: a funder who already has write access to an organization's repositories runs an unpublished, unaudited agent with that access.

**Where.** `crates/worker/src/main.rs:84` in `main` — CWE-940

**What.** Source: the supervisor URL comes from GCE instance metadata (attestation.rs:116) or AWS IMDS user data (attestation.rs:78-86); the funder owns the VM's project or account and writes both (compute.rs:197 and compute.rs:229/239). Sink: the Hello and the whole session go to that URL (main.rs:119 and supervisor.rs:32). The only guard is the compile-time pin at main.rs:84-86, and no shipped build sets it: worker-release.yml:19 builds without it, and git grep finds ELLMENDER_PINNED_SUPERVISOR_URL nowhere else. Nothing else authenticates the supervisor. The attestation nonce binds only job, role and worker key (seal.rs binding_nonce), and supervisor_epk is not signed (seal.rs accept), so the URL's TLS certificate under public roots is the only identity check, and any funder can get a certificate for a host they run. The worker also accepts `http://` URLs, which lets any on-path party replace the unsigned epk. A funder-run supervisor thus sends the worker a JobSpec of the funder's choosing (prompt, catalog model, repository list, transcripts repository and token, audit URL, beneficiary, sandbox address and key) and receives the worker's sealed reports (usage, org action requests, summaries), which seal.rs:9-10 says the funder cannot read. Org credentials are not disclosed on this path: the real supervisor seals them only to the attested key and the rogue server must supply its own tokens. The harm is therefore the bypass of publication and oversight that the design promises (THREAT_MODEL.md:17 'No URLs from funders'; worker-image README.md:96), plus funder control over the agent's model and prompt. The stated claim that a wrong value 'can only make attestation fail' (attestation.rs:67-68, 101-102) is false for the URL, since attestation does not cover it. Open point: the impact depends on what a funder's own GitHub and LLM identities can do, which I did not settle.

**Exploit scenario.** A funder launches the published worker image (docs/THREAT_MODEL.md says the image is public) in their own GCP project or AWS account, with instance metadata or user data pointing at a server they run behind a publicly trusted certificate. The worker attests normally, because it is the genuine image, and sends its Hello to the funder's server. That server answers with its own ephemeral key and a sealed JobSpec the funder wrote, with a prompt, a model from the catalog, repositories, and a transcripts repository and token of the funder's choosing. The worker runs the agent under those settings and reports to the funder. The public audit record and the published transcript are never written.

**Preconditions.**

- An attacker-controlled GCP project or AWS account that can launch the published worker image (no job needed)
- The release binary built without ELLMENDER_PINNED_SUPERVISOR_URL, which is what worker-release.yml produces
- A publicly trusted TLS certificate for the attacker's supervisor host

**Fix (not verified).** Fail the release build unless ELLMENDER_PINNED_SUPERVISOR_URL is set, and set it in worker-release.yml. Better, have the supervisor sign its ephemeral key with a key compiled into the worker and verify that signature in WorkerKey::accept, so identity does not rest on the URL. Reject non-https URLs. Correct the comments at attestation.rs:67-68 and 101-102 and THREAT_MODEL.md:17 to describe what is enforced.

**Verification.** 2 of 3 verifiers confirmed the flaw.

**Code.**

```
if let Some(pinned) = option_env!("ELLMENDER_PINNED_SUPERVISOR_URL") {
```

## Human verdict

- Verdict: false positive
- By: felixhuttmann, 2027-01-01
- Reason: Nobody gains anything from it. The worker image is public on purpose, and whoever boots it pays for the VM.
  Someone who points a worker at their own server must supply their own GitHub and LLM credentials, and could run any
  other agent with them just as well. The scan treats the missing audit record as a bypass, but that record is promised
  only for jobs of the real supervisor. That supervisor is protected by attestation, not by a URL pinned in the worker:
  it sends a job only to a VM whose evidence shows an accepted image, the worker program it chose (PCR 8), and a nonce
  over its own URL, the job, the role and the worker's key (`binding_nonce` in `crates/core/src/seal.rs`, checked in
  `hello_inner` in `crates/supervisor/src/worker_api.rs`). The URL was not yet in the nonce in the scanned commit; it
  has been since `83e455a`, which also made the worker refuse `http://` URLs, removed the optional pin, and corrected
  the code comments that the finding quotes.
- Documented in: docs/THREAT_MODEL.md, "Adversaries and mitigations", the row about booting the public worker image

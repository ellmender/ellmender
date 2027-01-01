# F3 — Worker binary from the mutable latest release is executed with no digest or signature check, outside the attestation

- Severity: HIGH
- Confidence: medium
- Category: Download of Code Without Integrity Check
- Fingerprint: `v3:70e02fe67712f31b110e7e7e6d95c09a0c4787d9b72781ee80f6194e738bdc91`

**Impact.** Code execution inside every attested proxy and sandbox VM, with the job's GitHub token (contents write on all non-reserved org repositories), transcripts token, LLM access and live access. Integrity of the organization's code and releases, and confidentiality of funders' LLM credentials.

**Where.** `deploy/worker-image/start-worker:14` in `start-worker (top-level script)` — CWE-494

**What.** Source: the bytes served at the fixed URL releases/latest/download (start-worker:6), which whoever can publish a release on ellmender/ellmender controls. Sink: the exec at line 14 runs what lines 9-11 downloaded, with no comparison to any digest or signature. The .sha256 file that the release job publishes (worker-release.yml:22) is never fetched, and line 13 only echoes the hash to the console. The attestation that the supervisor checks covers PCRs and the nonce, not this binary (crates/supervisor/src/worker_api.rs:35-70 hello_inner; docs/THREAT_MODEL.md:19 and deploy/worker-image/README.md:91-98 state this trust). Once attested, the proxy receives its credentials (worker_api.rs:176-178 credentials_for: GitHub token with contents write on every non-reserved org repository, transcripts token, LLM access, live access; crates/worker/src/supervisor.rs:53-57). Every new worker VM runs this script at boot in both roles (ellmender-worker.service:19), so a bad release reaches the next job with no image rebuild. Who can publish (point 3): the code does not gate publication. The release job runs on any pushed worker-v\* tag, builds the tagged commit whatever branch it is on, and publishes with --latest; --verify-tag only checks that the tag exists (worker-release.yml:7, :27). The Terraform defines rulesets only for audit and transcripts (deploy/terraform/github/main.tf:96-114) and none for the source repository (:118-132). Publishers are therefore: anyone with write access to ellmender/ellmender; the GitHub App, whose key the operator holds and whose default permissions include contents, workflows and administration write (deploy/terraform/github/github-app.json; deploy/terraform/github/README.md:8-9); and any third-party action that the release job runs (worker-release.yml:14-15). Jobs and funders are not publishers as far as the code shows: worker tokens are scoped to worker_repos, which excludes the source repository (worker_api.rs:150-166; crates/supervisor/src/config.rs:207-209), and I found no other path from job input to a release or tag. Not settled: GitHub-side settings (members, tag rulesets, two-factor policy) live outside the repository, so I could not check them. The exploit needs a privilege the threat model treats as trusted (asset 1), so the rating is HIGH rather than CRITICAL.

docs/THREAT_MODEL.md:19 could excuse this flaw. The scan took that into account and reports it anyway: The document trusts GitHub releases of the operator's repository, yet the release job has no branch or tag gate in code, so any write-capable account or third-party action in that job can publish a binary that receives funders' credentials.

**Exploit scenario.** A person with write access to ellmender/ellmender, or holding the App key, pushes a worker-v\* tag whose commit adds malicious code to the worker. The release job builds it and publishes it as latest. The next worker VM boot downloads and executes it. The attested proxy then holds the job's GitHub token (contents write on all non-reserved org repositories), its transcripts token and its LLM and live access, all of which the malicious worker can exfiltrate or use to push code into org repositories.

**Preconditions.**

- Write access to ellmender/ellmender, or the GitHub App's private key, or a compromised third-party action in the release job
- A worker VM boots after the release (each job boots new VMs)

**Fix (not verified).** Pin the worker by digest in the image, or measure the binary into a PCR before exec (tpm2_pcrextend is already in the image) and make the supervisor's reference measurements cover it. Protect the source repository with a tag ruleset for worker-v\* and require the tagged commit to be on the default branch. Sign the release and verify its provenance before boot. Do not promote every pushed tag to --latest without a gate. Pin third-party actions to commit SHAs and set persist-credentials: false on checkout.

**Verification.** 2 of 3 verifiers confirmed the flaw.

**Code.**

```
exec "$dir/ellmender-worker" "$@"
```

## Human verdict

- Verdict: false positive
- By: felixhuttmann, 2027-01-01
- Reason: The main flaw existed in the scanned commit and is fixed. Since `83e455a`, the supervisor's configuration lists
  the worker programs by SHA-256, and the image measures what it runs into PCR 8. Since `f874c27`, that is the boot
  script (`crates/core/src/worker-boot.sh`), which checks the worker's hash before it runs it. The supervisor sends a job
  only to a VM whose PCR 8 shows the job's script or, for the previous images, the program's hash (`ensure_worker` in
  `crates/core/src/attest.rs`). The main instance has accepted only measuring images since `327d72a`. So a new or changed
  release has no effect until the operator lists its hash. The actions of the release job are pinned to commits since
  `777de1d`. What remains is not a flaw but trust that the system needs: in the operator, in whoever can write to the
  source repository or has the App key, and in the Rust toolchain and the dependencies that the build downloads. Nobody
  gains anything from it who does not already have that trust.
- Documented in: docs/THREAT_MODEL.md, "Adversaries and mitigations", the row about running a different worker program

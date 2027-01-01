# F24 — Release job leaves its contents:write token in the checkout, where build and test code can read it before the worker binary is published

- Severity: MEDIUM
- Confidence: medium
- Category: Insufficiently Protected Credentials
- Fingerprint: `v3:57e3b4ae91c67d09c8383bf27e4c373f1b7e4224f6ef5715d5bbb9cbff5b58c1`

**Impact.** Confidentiality of every funder's LLM keys and job GitHub tokens, and integrity of the worker code in every job. This also breaks the integrity of the organization's releases, which THREAT_MODEL names as the first asset.

**Where.** `.github/workflows/worker-release.yml:14` in `release` — CWE-522

**What.** The untrusted code is what the release job executes before it publishes: the tests and build scripts of the tagged commit, the build scripts of every locked dependency, and the third-party action dtolnay/`rust-toolchain@stable`, which is referenced by a mutable name rather than a commit. The sink is the checkout at line 14. actions/`checkout@v4` runs with its default persist-credentials (true, and this workflow does not set it to false), so the job's GITHUB_TOKEN is written into .git/config. The workflow grants that token contents: write at line 9. Steps 15 and 16 then run third-party action code and cargo test with the workspace and dependency code, and only after that does step 27 publish a release with --latest. deploy/worker-image/start-worker line 6 downloads releases/latest on every worker boot and runs it with no checksum or signature check. docs/THREAT_MODEL.md line 19 states the binary is not measured and that GitHub releases of the operator's repository are trusted, so whatever that release carries runs in every funder's worker VM. Checked: the build steps and the publish step are in one job, and there is no per-job token scoping. Not settled: whether tag protection limits who can push worker-v\* tags. deploy/terraform/github/main.tf defines a ruleset only for audit and transcripts (lines 96-101), so no ruleset for the source repository is visible in code. Whether the upstream action is compromised, or whether malicious code has been merged into the tagged commit, I could not establish from the repository, and I did not run anything.

**Exploit scenario.** A maintainer pushes a worker-v\* tag, as a routine release. Code that runs in the job before publishing (a compromised dtolnay/rust-toolchain release, a malicious test or build.rs in the tagged tree, or a poisoned locked dependency) reads the extraheader token from .git/config. It then uses that token, which has contents:write, to publish a new release with --latest and a malicious ellmender-worker-x86_64-linux. Each new worker VM in every funder's cloud downloads and runs that binary at boot. The proxy VM holds the funder's LLM credentials and the job-scoped GitHub token, and the release is not measured, so attestation does not catch it.

**Preconditions.**

- A maintainer pushes a worker-v\* tag, which triggers the job (a routine action).
- Either the referenced third-party action is compromised, or malicious code is in the tagged tree or a locked dependency's build script.
- No code-enforced control on tag pushes or on merges to the source repository, as far as the repository shows.

**Fix (not verified).** Set persist-credentials: false on actions/checkout. Put contents: write only on the publish job, and only on the publish step if possible. Build and test in a job without a write token. Pin third-party actions to full commit SHAs, including dtolnay/rust-toolchain. Consider requiring a signed or measured worker binary, so that a release alone cannot change what runs in worker VMs.

**Verification.** 2 of 3 verifiers confirmed the flaw.

**Code.**

```
- uses: actions/checkout@v4
```

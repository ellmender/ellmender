# F22 — Worker tokens can read and change draft security advisories, which hold private vulnerability reports

- Severity: MEDIUM
- Confidence: medium
- Category: Exposure of Sensitive Information to an Unauthorized Actor
- Fingerprint: `v3:31e5ac02f4a5fd358b1bb861cf776c6715ccb0892b53364e0f67af3482061a13`

**Impact.** Disclosure of unpublished vulnerability reports from every public organization repository to a beneficiary, and through the published transcript to the public. Publication of advisories under the organization's name.

**Where.** `crates/core/src/github.rs:127` in `App::worker_permissions` — CWE-200

**What.** Source: the permission grant, which the code comment justifies with a false premise. Draft advisories are how private vulnerability reports look before disclosure, so the claim that advisories are only for public vulnerabilities does not hold. The worker token carries repository_advisories write over every in-scope repository (worker_api.rs:176). The github tool has no path restriction for GET (tools.rs:313-336), and its results are recorded in the transcript, which the threat model says is published (THREAT_MODEL.md:46). A job can therefore list drafts of in-scope repositories and publish their text. Write access also lets a job edit or publish advisories under the org's name. Step not settled: whether GitHub's list endpoint returns drafts to a write-level installation token; I expect it does for private reports, but that is GitHub behaviour I did not verify.

docs/THREAT_MODEL.md:45-47 could excuse this flaw. The scan took that into account and reports it anyway: The residual-risk note accepts draft exposure on the premise that advisories hold only already-public vulnerabilities, which understates what drafts can hold once private reports are filed as drafts.

**Exploit scenario.** A funded beneficiary asks the model to fetch the security advisories of an in-scope repository; the drafted private reports come back in the tool result and are published with the transcript.

**Preconditions.**

- A funded job
- The organization holds draft advisories
- The model cooperates with the request

**Fix (not verified).** Remove repository_advisories from worker_permissions unless a job needs it. If it is needed, scope it per repository and keep draft content out of published output.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
"repository_advisories": "write",
```

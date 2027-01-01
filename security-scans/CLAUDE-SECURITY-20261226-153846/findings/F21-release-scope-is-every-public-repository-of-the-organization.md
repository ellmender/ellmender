# F21 — Release scope is every public repository of the organization, not the job's own repository, contrary to the stated per-fork binding

- Severity: MEDIUM
- Confidence: medium
- Category: Incorrect Authorization
- Fingerprint: `v3:79b8178a0c4331b156cfb24c6d50dd489157332eff1e80ed9a81a66b74b49ba3`

**Impact.** Cross-tenant publication: one funder's or beneficiary's job can release new versions under another fork's PyPI or npm name.

**Where.** `crates/supervisor/src/org_actions.rs:34` in `job_repo` — CWE-863

**What.** Untrusted source: the repo argument of publish_pypi and publish_npm, supplied by the job. Dangerous sink: the upload under another repository's project name. job_repo accepts any repository in github_repos, which is every public non-reserved organization repository (worker_api.rs:152-171), not the job's own repository. The thread's repository (job.thread.repo) is never checked. So a job started on repository A can publish a new version of repository B's project, from any commit it can write to. Repositories a.b and a-b normalize to one PyPI project, so the binding is not one to one even inside the organization. The documentation in pypi.rs and THREAT_MODEL states a stronger guarantee than the code gives.

docs/THREAT_MODEL.md:38 could excuse this flaw. The scan took that into account and reports it anyway: It limits publishing to repositories a job may write to, but the worker token extends that to every public organization repository, so its promise that a fork cannot overwrite another fork's project does not hold.

**Exploit scenario.** A beneficiary whose grant starts at fork A builds fork B at a commit it pushed to B, and publishes ellmender-B from it, although the documentation says a job cannot publish another fork's project.

**Preconditions.**

- A job from a funded grant
- Target repository is public and in scope

**Fix (not verified).** Bind the publish scope to the repository of the job's grant or thread, and refuse two repository names that normalize to the same project name.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
.find(|r| r.eq_ignore_ascii_case(name))
```

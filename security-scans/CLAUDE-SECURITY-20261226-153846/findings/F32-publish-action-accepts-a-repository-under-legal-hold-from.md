# F32 — Publish action accepts a repository under legal hold from the job's stale scope list, so its build can be released to PyPI or npm

- Severity: LOW
- Confidence: high
- Category: Incorrect Authorization
- Fingerprint: `v3:e478dee12cfc08586fac9e150b2dccbcab5e130dce461d4193c0eb780325bb37`

**Impact.** Public, irreversible release to PyPI or npm of content that the operator has put under legal hold. Possible for the remaining life of the job, up to the 180-minute default.

**Where.** `crates/supervisor/src/org_actions.rs:112` in `execute` — CWE-863

**What.** The untrusted input is the worker's org_action in its report, and the sink is the PublishPypi arm, which passes job_repo and then dispatches a publish to PyPI (and the npm arm does the same at line 160). job_repo checks only job.github_repos, a snapshot that is set at attestation and refreshed only when the worker calls /credentials. The takedown index is loaded at line 42 but the build and publish arms never consult it; only Fork and CreateRepo do. Open point: a fresh build of a now-private repository probably fails, because the dists workflow checks out with the default token, so the realistic exposure is a build that completed before the takedown.

**Exploit scenario.** A job builds a commit of a repository, then the repository is taken down. The job's scope list still contains the repository, because the worker has not renewed credentials. The worker then requests publish_pypi for that build, and the supervisor uploads the release to PyPI. A published version cannot be replaced.

**Preconditions.**

- A job is running when the takedown is filed
- The repository had a successful build for the commit before the takedown
- The worker does not refresh its credentials, which it need not do to request a publish

**Fix (not verified).** Check the takedown index inside job_repo, or in each build and publish arm, rather than trusting the worker-refreshed snapshot. Refuse publish and build for held repositories, and stop jobs when a takedown is recorded.

**Verification.** 3 of 3 verifiers confirmed the flaw. F32: severity lowered from MEDIUM to LOW by the panel (confirming votes: LOW, MEDIUM, LOW).

**Code.**

```
let name = job_repo(state, job, repo)?;
```

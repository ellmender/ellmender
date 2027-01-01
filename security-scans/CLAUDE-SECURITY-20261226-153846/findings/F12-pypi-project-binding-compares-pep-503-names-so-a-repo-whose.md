# F12 — PyPI project binding compares PEP 503 names, so a repo whose name differs only in separators publishes into another repo's project

- Severity: MEDIUM
- Confidence: high
- Category: Improper Input Validation
- Fingerprint: `v3:a7a8b5acb1a98d0aa2fd575f23376fc4c248d7537c6c4ce1e35bc6cd7c8ae187`

**Impact.** Integrity of PyPI packages released by the ellmender under its own account: a hostile release can replace the latest version of another fork's project, which is code execution for its users. Confidentiality is not affected.

**Where.** `crates/supervisor/src/pypi.rs:192` in `check_release` — CWE-1289

**What.** Untrusted input is the worker's publish_pypi action (org_actions.rs:104-127), which names a repo the job may write to. The sink is the upload (org_actions.rs:239) into a PyPI project chosen by normalization. normalize (pypi.rs:61-76) collapses '-', '\_' and '.' into one '-' and lowercases, and project_for_repo (pypi.rs:55-57) normalizes prefix plus repo, so repos 'x-y', 'x_y' and 'x.y' all map to project 'ellmender-x-y'. check_release (pypi.rs:185-201) only compares normalized names, so it does not stop a release built from repo 'x_y' from being uploaded to the project released from 'x-y'. GitHub treats these as distinct repos, and valid_repo_name (org_actions.rs:17-20) allows '\_' and '.', so a job can create or fork such a repo (org_actions.rs:44-75; create_repo makes public repos, github.rs:410-416). The module comment (pypi.rs:18-21) and THREAT_MODEL.md:38 claim a fork cannot overwrite another fork's project; the code does not enforce that. The unit test (pypi.rs:280) covers case only, not separators. Not settled: whether the operator's PyPI account has other safeguards on the project; I did not check PyPI-side policy.

**Exploit scenario.** A funded job (or a job steered by a hostile funder or by injected text in a public thread) creates or forks a public org repo named 'numexpr_fast' while the project 'ellmender-numexpr-fast' exists on PyPI from repo 'numexpr-fast'. It pushes code with a higher version, runs build_python_dists and publish_pypi with repo 'numexpr_fast'. The files are named and labelled for 'ellmender_numexpr_fast', pass check_release, and upload as the new latest version of the other fork's project. Users who install that project then receive the attacker's code.

**Preconditions.**

- PyPI publishing configured (\[pypi] section and a pypi.org or TestPyPI token)
- A job that can create, fork or already own a repository whose name differs from an existing released repository only in '-', '\_' or '.'
- The job's agent carries out the build and publish actions (a funded job or prompt injection)

**Fix (not verified).** Bind the project to the exact repository name, not the normalized one: reject a publish when another repository of the org maps to the same normalized project, or keep a stored project-to-repo ownership record and check it before upload. Add a test for names that differ only in separators.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
normalize(&d.name) == project,
```

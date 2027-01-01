# F46 — publish_pypi uploads the artifacts of whatever run id the task names, without the dispatch-time run checks

- Severity: LOW
- Confidence: medium
- Category: Insufficient Verification of Data Authenticity
- Fingerprint: `v3:00a2e0745fdd6a23d87f92293758ace3a273ce029cf2a5e3d03085d923ca1990`

**Impact.** Upload of unreviewed or mismatched distributions to the public PyPI index under the org's token, with an audit record that attributes them to the requested commit. Integrity of the release provenance is broken, and the upload is not reversible on PyPI.

**Where.** `crates/supervisor/src/org_actions.rs:236` in `publish_pypi` — CWE-345

**What.** Untrusted source: run_id, repo, sha and index in a PublishPypi payload, which an outside client controls only through the unauthenticated /task route of combined server mode (main.rs:444). Sink: collect lists and downloads the dists-\* artifacts of that run id and uploads them. The checks that bind the run to the repository and commit (display title with repo and sha, workflow path, dists default branch, conclusion success) run only in find_run, which is called only at dispatch (org_actions.rs:114) and never in the task. The sha argument is only a label in the audit record and comment (org_actions.rs:249,257,263). Point 3 depends on the route finding's exposure condition; in Cloud deployments the payload comes from IAM-protected Cloud Tasks or Lambda and the trust is by design. Point 4 is settled for the route: the attacker publishes artifacts whose run did not match the named commit, or whose run failed, under the org's PyPI token, with the audit record showing the requested commit. Two hurdles hold it back: the attacker must know a dists run id with dists-\* artifacts, and check_release (pypi.rs:185-201) limits the files to the project named by repo under the prefix. I did not verify that dists run ids are discoverable by an outside party.

**Exploit scenario.** With access to the combined-mode route, an attacker posts {"kind":"publish_pypi","repo":"X","sha":"&lt;40 hex>","index":"pypi","run_id":N,...} where run N is a dists run whose artifacts were built for another commit or whose conclusion is failure. The task uploads those files to PyPI under ellmender-X, as long as their metadata names that project.

**Preconditions.**

- The combined-mode /task route is reachable (see the route finding's preconditions)
- The attacker knows a dists run id that holds dists-\* artifacts, and the artifacts' metadata matches the chosen project

**Fix (not verified).** Re-run the find_run binding inside publish_pypi and publish_npm before collect: fetch the run by id and check its display title (repo and sha), workflow path, head branch and conclusion success, and fail if any differ. Do not rely on the payload alone.

**Verification.** 2 of 2 verifiers confirmed the flaw. F46: severity lowered from MEDIUM to LOW by the panel (confirming votes: LOW, LOW).

**Code.**

```
let dists = crate::pypi::collect(&gh, &cfg.org, pypi, run_id, &project).await?;
```

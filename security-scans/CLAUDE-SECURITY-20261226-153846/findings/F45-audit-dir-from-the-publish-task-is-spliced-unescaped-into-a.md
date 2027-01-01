# F45 — audit_dir from the publish task is spliced unescaped into a GitHub contents path, so the write can leave the audit repository

- Severity: LOW
- Confidence: medium
- Category: Path Traversal
- Fingerprint: `v3:69ad59f1c00585cb5e765e0dfbf8c1ecafa407958fba222aef0c837960b30504`

**Impact.** Write access, through the App installation, to the contents of any organization repository under file names npm-&lt;digits>.md, pypi-&lt;digits>.md or testpypi-&lt;digits>.md, with attacker-chosen content. Forged or overwritten entries in the public audit log.

**Where.** `crates/core/src/github.rs:382` in `Gh::write_file` — CWE-22

**What.** Untrusted source: the audit_dir string of the same POST /task body (tasks.rs:41, 96-97). It is concatenated with a fixed suffix (org_actions.rs:303, and org_actions.rs:262 for PyPI) and passed through audit::write (audit.rs:54-57), which reads the blob sha and then writes. Sink: Gh::write_file formats the path into /repos/{repo}/contents/{path} with no check for dot segments, query or fragment characters. Open point: a '../' audit_dir escapes the audit repository only if reqwest's URL parser normalizes dot segments (WHATWG rules in the url crate); I relied on that library behavior and did not run it. Without traversal, the write still replaces an existing audit record in the public audit repository, because the sha read at audit.rs:56 lets the PUT overwrite it.

**Exploit scenario.** A client posts PublishNpm with audit_dir set to '../../&lt;other-repo>/contents/&lt;dir>'. The App installation token then creates or replaces '&lt;dir>/npm-&lt;run_id>.md' in another repository of the organization, committing to its default branch. Setting audit_dir to an existing job folder replaces that job's npm record in the public audit log.

**Preconditions.**

- ELLMENDER_ROLE unset (combined role) and a publicly reachable listener
- For traversal: reqwest normalizes '..' segments (library behavior, not run)

**Fix (not verified).** Validate audit_dir against the job folder layout (jobs/&lt;digits>/... with the segment rules of audit::job_dir), reject '.', '..', '?' and '#', and percent-encode path segments in Gh::write_file and Gh::read_file.

**Verification.** 2 of 3 verifiers confirmed the flaw. F45: severity lowered from MEDIUM to LOW by the panel (confirming votes: LOW, LOW).

**Code.**

```
let v = self.api(reqwest::Method::PUT, &format!("/repos/{repo}/contents/{path}"), Some(&body)).await?;
```

# F43 — publish_pypi writes its audit record to a payload-supplied path, so dot segments and a fragment reach any contents path of an org repository

- Severity: LOW
- Confidence: medium
- Category: Path Traversal
- Fingerprint: `v3:8509cd6e6d1c51760361773c2878075c4aaf66f537b55f21ee7917aeaa9769b9`

**Impact.** Integrity of any file in any repository the installation covers, including the audit log, the takedown index and the budget ledger in the audit repository (which another component parses as JSON), and files in source repositories. Overwriting a takedown or ledger file can break legal-hold and budget enforcement. No read-back to the attacker was found.

**Where.** `crates/supervisor/src/org_actions.rs:262` in `publish_pypi` — CWE-22 (also CWE-345)

**What.** Source: audit_dir is a String in the PublishPypi task payload, reachable through the unauthenticated /task route (main.rs:444, tasks.rs:93-94). Sink: the value is concatenated into a GitHub contents path with no check (org_actions.rs:262). audit::write then reads and writes that path with the installation token (audit.rs:54-57, core github.rs:361-362 and 374-382), and Gh::api builds the request as format!("{}{path}", self.api) (github.rs:196). reqwest parses that string as a URL, so '..' segments climb out of /repos/&lt;audit>/contents/ into /repos/&lt;org>/&lt;other>/contents/, and a '#' drops the fixed '/&lt;index>-&lt;run_id>.md' suffix as a fragment. A GET then fetches the target file's sha, and the PUT overwrites it. The write runs before the outcome is checked: the upload is in an async block with no '?' on it (org_actions.rs:235-244), and the record is written regardless (line 262), so no valid dists run is needed. The installation token is not restricted to one repository (state.rs:54-56, github.rs:66-69), and the app grants contents, workflows and administration write (deploy/terraform/github/github-app.json). Open points: I did not run reqwest, so the URL normalization is from the WHATWG spec; whether the GitHub API accepts the traversed path was not tested. Also CWE-345: Untrusted source: audit_dir, run_id, job_id, repo, sha, and the thread (repo, number, node id) in the PublishPypi or PublishNpm payload, which an outside client controls through the unauthenticated /task route of combined server mode (main.rs:444). Sink 1 (this line): audit::write takes the path from audit_dir and overwrites the file at that path if one exists (audit.rs:54-58 reads the existing sha, then writes with it), so existing records can be replaced and new records forged in the audit repo. Sink 2 (org_actions.rs:263): gh.comment posts to the payload's thread with the App's token (core github.rs:339-345), so the bot can comment in any issue or discussion the App can write, including private repositories and the legal repository. The body is a fixed template, but its repo, sha, project, version and error text are not validated (org_actions.rs:249-253, 257). Point 3 depends on the route exposure condition. Point 4 is settled: the audit log is the org's published record (jobs.rs:107-108), so forging entries there and posting as the bot in private threads are real integrity impacts. Overwriting an existing record needs its path (the job's audit directory and run id), while creating new files does not. I did not verify GitHub's handling of '..' segments in the contents API path.

**Exploit scenario.** A client posts {"kind":"publish_pypi","audit_dir":"../../../repos/&lt;org>/&lt;target>/contents/&lt;path>#",...} with a configured PyPI index. The supervisor overwrites or creates &lt;path> on the default branch of &lt;target> under the app's identity, and the record content has attacker-chosen job, repo, sha and project text.

**Preconditions.**

- Unauthenticated /task route reachable (see the route finding in main.rs:444)
- A PyPI or TestPyPI token configured, since the early returns at org_actions.rs:228-230 happen before the write
- Non-default: PyPI publication enabled

**Fix (not verified).** Build the audit path from validated components only (the job folder from job_dir, the index id and run_id as integers); reject any audit_dir that is not a known job folder. Percent-encode path segments before splicing them into GitHub API URLs. Also CWE-345: Take the audit path and the thread from the job's own stored record, not from the task payload. Validate audit_dir as a path under the job's own directory. Create records only when they do not exist (no sha), and refuse to overwrite existing ones.

**Verification.** 3 of 3 verifiers confirmed the flaw. F43: severity lowered from MEDIUM to LOW by the panel (confirming votes: LOW, MEDIUM, LOW).

**Code.**

```
let url = crate::audit::write(&gh, cfg, &format!("{audit_dir}/{}-{run_id}.md", index.id()), &record, &format!("job {job_id}: {index_name} {project}")).await?;
```

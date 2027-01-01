# F61 — publish_pypi comments with the installation token on a thread named by the task payload

- Severity: LOW
- Confidence: medium
- Category: Incorrect Authorization
- Fingerprint: `v3:54fee02f10a46dd7f77dafb41fd8e822b239f42d20ee655d80ac27297ecf1519`

**Impact.** Spoofed bot comments in arbitrary issues and discussions the installation can comment on. Confidentiality and availability are not affected.

**Where.** `crates/supervisor/src/org_actions.rs:263` in `publish_pypi` — CWE-863

**What.** Source: the thread argument is a Thread deserialized from the unauthenticated /task payload (main.rs:444, tasks.rs:93-94, org_actions.rs:224). Sink: Gh::comment posts with the installation token to thread.repo spliced into an issue comments path, or to any discussion identified by node_id (github.rs:339-353, 344). The worker path strips the thread to the job's own thread (thread_ref, org_actions.rs:197-202), but the task path does not. Settled: the comment body is the fixed publication line with attacker-chosen project, sha and job text, plus the audit link, which points at the path from the earlier sink. The same call exists at org_actions.rs:304 for publish_npm. Open point: whether the installation token can comment on every repository, which I did not check.

**Exploit scenario.** A client posts a publish_pypi task whose thread names an issue in any repository, or a discussion node id, so the org's bot posts the fixed-format publication text with attacker-chosen fields and a link into it.

**Preconditions.**

- Unauthenticated /task route reachable (main.rs:444)
- PyPI token configured for the chosen index, since the earlier '?' returns come first (org_actions.rs:228-230)

**Fix (not verified).** Use the job's own thread from the job record, not a thread carried in the task payload, and do not accept a repository name from the payload in the comment path.

**Verification.** 2 of 3 verifiers confirmed the flaw.

**Code.**

```
gh.comment(thread, &format!("{line} ([audit record]({url}))")).await?;
```

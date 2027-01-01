# F42 — Thread taken from the publish task sets the repository and thread for the bot's comment with no check against the organization

- Severity: LOW
- Confidence: medium
- Category: Improper Input Validation
- Fingerprint: `v3:2b9fae3bfef3f0656c25ac938bdf643d208addeeb958e908bd8724816d8c7f61`

**Impact.** Bot-identity comments in any organization thread, including fake publication notices that link to the audit record. The thread binding that the org action enforces is absent.

**Where.** `crates/core/src/github.rs:344` in `Gh::comment` — CWE-20 (also CWE-22)

**What.** Untrusted source: the Thread object in the same POST /task body (tasks.rs:37-41 for PublishPypi and PublishNpm, both of which carry a full Thread). Sink: Gh::comment posts the body to /repos/{thread.repo}/issues/{n}/comments without any check on thread.repo (github.rs:344), or runs a GraphQL addDiscussionComment mutation with the request's node_id (github.rs:349-355). The org path replaces the thread with the job's own thread (org_actions.rs:124, 170, thread_ref at :196-202); the task path does not. Open point: reachability as in the first finding. Also CWE-22: Source: the thread object in the publish task body. Its repo field is a plain String with no check (core github.rs:171-181, deserialised from tasks.rs:38/41). Sink: Gh::comment formats thread.repo into /repos/{repo}/issues/{n}/comments (github.rs:344) and POSTs {"body": ...} through Gh::api. Dot segments in repo reach other GitHub endpoints as the supervisor's token. The body is built from the publish outcome, so the caller controls part of its text. Called from org_actions.rs:263 and 304. Normal threads come from GitHub, so the flaw is in the task path. The reach of the supervisor's token is not visible here.

**Exploit scenario.** A client posts PublishNpm with thread.repo set to any repository the App can reach and thread.thread.number set to any issue, and the body is posted as the organization's bot. A discussion node_id does the same for any discussion.

**Preconditions.**

- ELLMENDER_ROLE unset (combined role) and a publicly reachable listener

**Fix (not verified).** Use the job's thread only, as the org path does, and validate thread.repo against the organization and its repository names. Do not accept a Thread from a request body. Also CWE-22: Validate thread.repo against the organization's repository-name pattern in the task executor, and percent-encode path segments in Gh::api. Do not accept a Thread from a request: rebuild it from GitHub in the executor.

**Verification.** 2 of 3 verifiers confirmed the flaw. F42: severity lowered from MEDIUM to LOW by the panel (confirming votes: LOW, LOW).

**Code.**

```
&format!("/repos/{}/issues/{}/comments", thread.repo, thread.thread.number),
```

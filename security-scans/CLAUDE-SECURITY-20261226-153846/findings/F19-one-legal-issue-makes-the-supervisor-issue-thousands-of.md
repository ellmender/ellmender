# F19 — One legal issue makes the supervisor issue thousands of GitHub API calls, exhausting the App installation rate limit

- Severity: MEDIUM
- Confidence: medium
- Category: Allocation of Resources Without Limits or Throttling
- Fingerprint: `v3:5f87adf56c13b01e4bc65e8dfa4cc30744b82afc0b3f1f9e3287bfcd2e29804d`

**Impact.** Denial of service for the whole supervisor (every job and comment) until the rate window resets, and takedowns of real repositories can silently fail in the same window.

**Where.** `crates/supervisor/src/takedown.rs:46` in `handle` — CWE-770

**What.** Untrusted source: issue body from any user in the public legal repository (up to GitHub's body length limit). referenced_repos (takedown.rs:18-32) returns every distinct match with no cap. Sink: handle loops over all of them (takedown.rs:45) and calls gh.repo(full) for each (takedown.rs:46), a sequential GET /repos/{name} made with the installation token (github.rs:254-256). Every error, including rate-limit errors, is treated as not found and skipped (takedown.rs:46-47). Per-task time is bounded only by the tasks function timeout (aws main.tf: 300 s; Cloud Run tasks: 900 s), which still allows thousands of calls. GitHub's installation primary rate limit (external to this repository, typically 5,000 requests per hour) is shared by all jobs and comments. Not verified by a run. Side effect: when rate-limited, real repositories are silently not changed while all names are still recorded (takedown.rs:59-64), and the reply says no repository was found.

**Exploit scenario.** An anonymous user opens one legal issue listing a few thousand distinct nonexistent ellmender/&lt;name> strings. The supervisor performs thousands of GET calls with its installation token, using up the hourly API budget that all its jobs, comments and audit writes need. The attacker repeats it each hour.

**Preconditions.**

- a GitHub account
- legal repository open to issues

**Fix (not verified).** Cap distinct names per request, check existence in one batched query, and treat rate-limit or server errors as retryable failures rather than as not found.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
if gh.repo(full).await.is_err() {
```

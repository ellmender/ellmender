# F9 — Any GitHub user's mention drives a full thread fetch (up to 31 API calls) before the grant check, draining the installation API quota

- Severity: MEDIUM
- Confidence: high
- Category: Allocation of Resources Without Limits or Throttling
- Fingerprint: `v3:c21e39ecdcda1700dc42fae1245ed2f7c60f74b18f7b0664149bd0ce95ac5f80`

**Impact.** Availability of the whole service, for as long as the quota stays exhausted. Repeatable. No confidentiality or integrity impact.

**Where.** `crates/supervisor/src/jobs.rs:59` in `on_post` — CWE-770

**What.** Untrusted source: the body and author of any comment or opening post in a public org repository (webhook.rs:57-80 verifies only the HMAC of GitHub's delivery and excludes bots and the bot itself). Dangerous sink: jobs.rs:59 calls gh.thread, which fetches the issue and then up to 30 pages of 100 comments (github.rs:267-288, break at page>=30), so up to 31 REST calls, before the grant lookup at jobs.rs:60 and before any authorization. Before that, jobs.rs:58 calls state.gh(), which mints a new installation token on every call (state.rs:54, github.rs:48-90: GET /orgs/{org}/installation plus POST access_tokens), so each mention costs at least 4 calls even on a thread with no comments. Nothing limits this: tasks.rs:54-57 spawns one unbounded tokio task per delivery in server mode, webhook.rs has no rate limit, the only rate limiter is for grant submissions (grants.rs:256-267), and the GCP Cloud Tasks queue caps dispatch at 5 per second (deploy/terraform/modules/supervisor-gcp/main.tf:250-254), which still allows several thousand calls per hour. An attacker can also open an issue containing the mention (webhook.rs:37, opening post), so no existing busy thread is needed. Worker tokens are minted from the same installation (worker_api.rs:176-178), so exhausting the quota also stalls running jobs' GitHub access, job results and ledger writes. Each fetched page is held in memory, so concurrent mentions on a long thread also hold many large bodies at once. Open points: GitHub's exact installation quota and secondary limits, which bound how fast one account can post, and whether the deployment's rate limits differ; I did not verify those. Scope note: I scanned the detached worktree at f421214 as dispatched; in this worktree the master ref resolves to 02b955e, so the branch tip may differ from the scanned commit.

docs/THREAT_MODEL.md:28-29 could excuse this flaw. The scan took that into account and reports it anyway: Those rows cover rate limits only for sign-ins and grant submissions, and they excuse nothing about mention-driven GitHub calls; this is not an overrule of the finding.

**Exploit scenario.** An attacker posts many comments that each mention '@ellmender' in a long org issue. Each one costs the installation about 33 GitHub requests before the dedupe runs, so the installation's hourly quota is used up. Until the quota resets, the bot cannot post job results, write audit records or handle takedowns, which blocks funded users' work.

**Preconditions.**

- A GitHub account (free to create)
- A public issue or discussion of the organization (anyone can comment)
- Faster with several accounts or a long issue; GitHub's per-account content limits slow a single account

**Fix (not verified).** Check grants before fetching the thread, using local state only. On the no-grant path, fetch only what the funding-notice dedupe needs, with a bound on pages. Cache the installation token instead of minting one per mention. Add a per-author and per-thread rate limit on the mention path and a concurrency cap on post tasks. Consider limiting the 30-page cap to the most recent comments.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
let thread = gh.thread(&post.repo, &post.thread).await?;
```

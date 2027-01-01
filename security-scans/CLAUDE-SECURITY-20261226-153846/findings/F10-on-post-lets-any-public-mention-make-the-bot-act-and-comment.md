# F10 — on_post lets any public mention make the bot act and comment in reserved repositories (audit, transcripts, ellmender source)

- Severity: MEDIUM
- Confidence: high
- Category: Incorrect Authorization
- Fingerprint: `v3:35046de40ff62a2ba66b719aa5ae5e5d491ce1904dfe6ae8a6b63029058e1bfe`

**Impact.** Attacker-chosen text published under the supervisor's bot identity in operator-owned repositories, including the one that publishes the software. This is spam and social-engineering exposure. Reserved repos are not written to, and no secrets are exposed.

**Where.** `crates/supervisor/src/jobs.rs:64` in `on_post` — CWE-863 (also CWE-799)

**What.** Untrusted source: the body of a new issue or comment in a public reserved repo that mentions the bot. webhook.rs:77-80 routes every public non-legal org repo to Task::Post, and on_post (jobs.rs:54-72) checks only the mention and the grant list, never state.cfg.reserved_repos(). Sink: jobs.rs:64 posts a comment with the supervisor's installation token into the reserved thread on the no-grant path, and jobs.rs:68 starts a funded job there whose final summary is posted into that thread at jobs.rs:719. The reserved list (config.rs:207-212) is enforced only for starting points (grants.rs:298) and worker write scope (worker_api.rs:154). Agent write access is not widened: job_repo (org_actions.rs:28) and the worker token scope (worker_api.rs:150-170) still exclude reserved repos, so the harm is supervisor-identity content in operator-owned repos, not a write to them. Open point, not settled: the dists repo has issues disabled, so it is reachable only if GitHub delivers pull-request comments as issue_comment events, which parse() accepts (webhook.rs:36); I did not verify delivery. Reachability of audit, transcripts and ellmender is settled: the terraform makes them public with has_issues=true (deploy/terraform/github/main.tf:75-86, 118-124). Also CWE-799: Source: any GitHub user who posts an @mention in a public issue or discussion of the org. webhook.rs:57-103 verifies the signature and the org and public-repo checks only, not the author; jobs.rs:55 checks only the mention text. Sink: jobs.rs:64 posts a top-level bot comment for an unfunded mention. The only throttle is explained_recently (jobs.rs:87-93), which looks for the marker in the bodies of the comments fetched by gh.thread. That fetch is incomplete: github.rs:284 stops after 30 pages (3,000 comments) for issues, and github.rs:306 fetches discussion comments with comments(first:100) and no cursor. In a discussion with more than 100 top-level comments the bot's earlier reply is not visible, so one account that mentions repeatedly gets a new reply each time (the bot posts top-level, github.rs:349-354). The docs promise one reply per thread and person (docs/ARCHITECTURE.md:48-49, docs/FUNDER_GUIDE.md:25). Separately, the limit is keyed by login, so N accounts produce N replies per thread, and no code caps replies across threads; the only rate limits in the supervisor are in grants.rs (sign-in and grant submission). Not settled: I assumed GitHub returns discussion comments oldest first, which is why the bot's reply falls outside the first 100. If it were newest first the discussion bypass would not occur, but the many-accounts spam would still hold. The issue path needs more than 3,000 comments. Impact: unbounded bot-authored comments in public org threads. That can get the App flagged for abuse and disrupt the service; no confidentiality or integrity impact.

**Exploit scenario.** A GitHub user opens an issue in ellmender/audit or ellmender/ellmender that mentions @ellmender. The bot posts a funding-instructions comment with the user's login and a pre-filled funding link into the operator's audit log or source repo (jobs.rs:64). The user can repeat this on each new issue, since the per-thread daily limit does not stop new threads. A user who funds their own work with their own cloud and LLM accounts can make the bot post the job's final summary, which the user controls through the prompt, under the ellmender\[bot] identity in the source repo (jobs.rs:719).

**Preconditions.**

- A GitHub account, for the funding-comment path
- For attacker-chosen summary text: a funded grant that the attacker sets up with their own cloud and LLM accounts
- Issues enabled on the reserved repo, as in the terraform

**Fix (not verified).** In on_post, check the thread's repository against cfg.reserved_repos() (and the legal routing) and ignore posts from reserved repos, as validate_starting_point already does for starting points. Also CWE-799: Decide the reply only from comments whose author is the bot account, and page through the whole thread (or store a per-(thread, login) record with an expiry in the existing store, which already holds other per-thread records). Add a global cap on replies to unfunded mentions per thread and per hour.

**Verification.** 3 of 3 verifiers confirmed the flaw.

**Code.**

```
gh.comment(&thread, &funding_instructions(state, &post.author, &here)).await?;
```

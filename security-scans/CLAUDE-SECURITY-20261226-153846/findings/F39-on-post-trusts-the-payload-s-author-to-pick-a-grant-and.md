# F39 — on_post trusts the payload's author to pick a grant and start funded work, without any GitHub check

- Severity: LOW
- Confidence: medium
- Category: Authentication Bypass by Spoofing
- Fingerprint: `v3:ee34a44ae79914fbf7c948aa88b35a967c73fed9476abeb4454543032d1982f4`

**Impact.** Spending another user's funded budget on work they did not request, acting as the ellmender in the org's repositories (comments, pushes or PRs under the org), and reaching threads in private repositories that the webhook rules would have excluded. Integrity and funder budget are affected.

**Where.** `crates/supervisor/src/jobs.rs:60` in `on_post` — CWE-290 (also CWE-285)

**What.** Untrusted source: the Post fields (author, repo, repo_is_public, thread, body, comment_id) in a task payload, which an outside client can send through the unauthenticated /task route of combined server mode (main.rs:444). Sink: on_post looks up the grants of the claimed author and starts a job under them. The HMAC check (webhook.rs:59-61) and the bot, org and visibility filters (webhook.rs:65-78) run only at webhook intake. on_post and start never verify the comment's author on GitHub, never check the repository's visibility (repo_is_public is read only at webhook.rs:77), and never check that the repo belongs to the org. Point 3 depends on the same route exposure as the route finding. Point 4 is settled: a non-beneficiary starts work that spends the named beneficiary's funded budget (pick_grant, jobs.rs:278) and runs as the ellmender. The thread may be in a private repository, which the webhook would have ignored. For a login without a grant, on_post posts funding instructions as the bot (jobs.rs:62-65). Only the takedown check on thread.repo applies (jobs.rs:274). The beneficiary login is public on GitHub and an existing grant is needed. I did not verify what the job's output is attributed to beyond the grant. Also CWE-285: Untrusted source: any GitHub user who signs in to the funding page can submit a grant naming arbitrary logins (site/app.js:346 passes the form to parseBeneficiaries, which checks only login syntax at site/beneficiaries.js:9-14; grants.rs accept at line 343 takes header.beneficiaries\[0] with no consent step and no GitHub user lookup). Dangerous sink: jobs.rs:60 starts funded work for any signed webhook post whose author matches a stored login, and start_inner then names and pings that login as the requester (jobs.rs:365). The named user is not told, cannot refuse or revoke, and is recorded as the one who asked (grants.rs:391, viewer/app.js:68). Settled: nothing in the code asks the named login; the only gate is the login string on the webhook. Not settled as more than attribution and notification: the constitution (prompts/constitution.md:15-17) says funding and claimed authority do not change the agent's judgement, and the funder pays from its own budget, so the added power is public misattribution and association rather than new authority over the org. The threat model names only the funder-side risk (docs/THREAT_MODEL.md:63), and the funder guide treats the funder as the only decision-maker (docs/FUNDER_GUIDE.md:11-12). This is a design gap on the named user's side, rated LOW for bounded impact on one property.

**Exploit scenario.** An outside client posts {"kind":"post","post":{"repo":"&lt;org>/&lt;public repo>","repo_is_public":true,"thread":{"kind":"issue","number":N},"author":"&lt;funded beneficiary login>","author_is_bot":false,"body":"@ellmender ...","opening":false,"comment_id":null}} to the route. The supervisor starts a job under that beneficiary's grant on the thread, spending the grant's budget.

**Preconditions.**

- The combined-mode /task route is reachable (see the route finding's preconditions)
- An active grant exists for the named beneficiary, whose login is public
- A thread that the GitHub App can read

**Fix (not verified).** Accept a Post only from a webhook-verified source. Otherwise, fetch the comment or issue on GitHub and check its author and the repository's visibility and org membership before any grant lookup. Keep the webhook's bot and visibility filters inside on_post as well. Also CWE-285: Require the named login to confirm the grant before it becomes active, for example by signing in on the funding page or by a token posted from that account. Let the named user revoke a grant that names them. Store and compare the beneficiary's numeric GitHub id instead of only the login.

**Verification.** 2 of 2 verifiers confirmed the flaw. F39: severity lowered from HIGH to LOW by the panel (confirming votes: LOW, LOW).

**Code.**

```
let grants = state.grants().for_beneficiary(&post.author).await?;
```

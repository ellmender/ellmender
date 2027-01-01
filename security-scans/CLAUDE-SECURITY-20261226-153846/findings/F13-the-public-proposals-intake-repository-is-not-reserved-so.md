# F13 — The public proposals intake repository is not reserved, so worker tokens get write access to it

- Severity: MEDIUM
- Confidence: high
- Category: Incorrect Authorization
- Fingerprint: `v3:764a5dd65b838f34cec93ec001b553e479e0b10ae35241529e1d42accc326854`

**Impact.** An agent steered by attacker-supplied proposal text can change the org's public intake repository (default branch contents, README, files), and post, edit or lock issues and discussions in it under the App's identity.

**Where.** `crates/supervisor/src/config.rs:208` in `Config::reserved_repos` — CWE-863

**What.** Untrusted input (anyone's issue or discussion in the proposals repo, which starts a job once funded) reaches the worker agent. The worker's credentials request mints an installation token scoped to every public, non-archived org repository that reserved_repos() does not name. reserved_repos() lists audit, transcripts, legal, source, .github and dists, but not proposals, which deploy/terraform/github/main.tf:68-71 creates as a public repo with discussions enabled. worker_repos therefore includes proposals, and credentials_for mints the worker token with App::worker_permissions(), which grants contents, issues, pull_requests, discussions and repository_advisories write. So a job's agent can push commits to the intake repo's default branch and post, edit or lock issues and discussions there under the App identity. Checked: main.tf defines rulesets only for audit and transcripts, so the code shows no branch protection on proposals. Open point: org-level rulesets, if any, are not in the code and I could not check them. Whether the worker needs contents write on proposals at all is a design question; the comment above reserved_repos() says reserved repos are ones the agent must never get write access to.

**Preconditions.**

- A funded job runs (anyone can fund a grant, per the proposals README, and a funder may be the beneficiary)
- The agent is steered by attacker-controlled proposal text (prompt injection)

**Fix (not verified).** Add the proposals repository to reserved_repos() (a proposals_repo config field defaulting to "proposals"), or do not give worker tokens contents write on it. Give the worker only the issue and discussion write it needs for comments on that repository, through a separate token.

**Verification.** 3 of 3 verifiers confirmed the flaw.

**Code.**

```
let mut repos = vec![self.audit_repo.clone(), self.transcripts_repo.clone(), self.legal_repo.clone(), self.source_repo.clone(), ".github".into()];
```

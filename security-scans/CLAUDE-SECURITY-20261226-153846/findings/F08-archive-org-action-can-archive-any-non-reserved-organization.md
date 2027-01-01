# F8 — Archive org action can archive any non-reserved organization repository, including ones outside the job's scope and under legal hold

- Severity: MEDIUM
- Confidence: high
- Category: Missing Authorization
- Fingerprint: `v3:5117eea79518b9b6eee447b072272d9a1cbd077719266788c65f11a376d89986`

**Impact.** Other projects become read-only and lose issue and pull request intake, and legal-hold repositories are changed against the stated policy. Availability and policy integrity are affected, and the change is reversible.

**Where.** `crates/supervisor/src/org_actions.rs:83` in `execute` — CWE-862 (also CWE-863)

**What.** Source: report.org_actions (worker_api.rs:299-303). The Archive branch (org_actions.rs:78-85) checks only that the name is valid and not in reserved_repos(). It does not call job_repo (job scope, lines 28-37) and does not check Takedowns, unlike Fork and CreateRepo (lines 54 and 74). Takedown handling states that legal hold means no further ellmender activity (takedown.rs:50 and its header comment). The token is the App installation token with full organization scope (github.rs:114-116). A funded beneficiary can therefore archive any public organization repository that is not reserved, including repositories no job may write to and repositories under legal hold. Archived repositories are read-only, so pushes, issues and pull requests are blocked. The proposals repository is Terraform-managed but not in reserved_repos() (config.rs:207-214). The org owner can reverse the archive. The 3-action limit bounds the count per job, not per grant. Also CWE-863: The Archive action comes from a worker's report (report_inner, worker_api.rs:276-303) and runs with gh = state.gh(), which is App::client() with token(None, None) (state.rs:54-56, github.rs:114-116): an installation token with no repository restriction. The only check is ensure!(!reserved...) at line 81, against the list that omits proposals (config.rs:208). Unlike the other repository actions, Archive does not check the job's repository list (job_repo, org_actions.rs:28-37), public visibility, or legal hold. A job can therefore archive proposals, which makes the intake read-only, and can archive any other non-reserved org repository, including private ones the job's own token never covered. Archiving is reversible by an org admin, and the number of actions per job is capped by max_org_actions_per_job (default 3). Open point: the code does not show whether the App installation covers every org repo, so the reach beyond proposals is what the code grants, not verified against GitHub.

**Exploit scenario.** A beneficiary asks to archive a repository it does not work on, for example the proposals intake or another fork. The supervisor archives it with its own token.

**Preconditions.**

- A funded grant (the beneficiary can trigger org actions)

**Fix (not verified).** Apply the same job_repo scope check and the Takedowns check to Archive as to the other repository actions, or restrict Archive to the job's own repositories. Also CWE-863: Apply the same job_repo check to Archive (the repository must be in the job's github_repos and public, and not under legal hold), or limit archive to repositories created or forked by the job. Also check the reserved list against the intake repository once it is added to it.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
gh.patch_repo(&full, json!({"archived": true})).await?;
```

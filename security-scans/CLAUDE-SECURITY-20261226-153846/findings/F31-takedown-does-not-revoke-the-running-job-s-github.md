# F31 — Takedown does not revoke the running job's GitHub installation token, so a held repository stays writable to the worker until the token expires

- Severity: LOW
- Confidence: high
- Category: Insufficient Session Expiration
- Fingerprint: `v3:5253fd7c5a16cc554db7775fa452c85151a04f2974fc35b3888935a60de3cb1f`

**Impact.** Integrity of a repository the operator has put under legal hold: the hold text promises no further ellmender activity, but commits can still land during the token lifetime. Bounded in time and limited to jobs already running at takedown time.

**Where.** `crates/supervisor/src/worker_api.rs:176` in `credentials_for` — CWE-613

**What.** Untrusted input is any GitHub user's opened issue in the public legal repository, which becomes a takedown that makes the named repository private (takedown.rs:50) and adds it to the hold index. The sink is the installation token minted at worker_api.rs:176 with contents:write, scoped to the repositories at mint time, and nothing revokes it. The takedown does not stop running jobs: the index is consulted only when a job starts (jobs.rs:273-274), and the tick and finish paths never check it. Open point: I did not verify GitHub's runtime behaviour for a token whose repository was made private; the code path and the roughly one-hour token life (jobs.rs:225-226) are what I could settle.

docs/ARCHITECTURE.md:249-250 could excuse this flaw. The scan took that into account and reports it anyway: This note limits the hold's removal to future worker tokens, but I did not treat that as excusing a running job, because the user-facing text at takedown.rs:55 promises no further ellmender activity.

**Exploit scenario.** A funded job is running on a repository when a takedown for that repository is filed. The worker keeps the token it already holds and pushes commits to the now-private repository until the token expires, roughly an hour later. A steered worker can deliberately keep using it.

**Preconditions.**

- A job is running with the repository in scope when the takedown is filed
- The worker keeps using the pre-takedown token (it need not be compromised)

**Fix (not verified).** On takedown, finish and terminate running jobs whose github_repos include a held repository (as stop_grant_jobs does for revoked grants). Where the supervisor still holds token values, revoke them with DELETE /installation/token. Do not rely on the one-hour expiry.

**Verification.** 2 of 2 verifiers confirmed the flaw. F31: severity lowered from MEDIUM to LOW by the panel (confirming votes: LOW, LOW).

**Code.**

```
let (github_token, github_expiry) = state.app.token(Some(&github_repos), Some(App::worker_permissions())).await?;
```

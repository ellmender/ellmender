# F36 — Takedown index records names of repositories that do not exist, so any GitHub user can block future repository names

- Severity: LOW
- Confidence: high
- Category: Improper Input Validation
- Fingerprint: `v3:edb6953d2f199258dca8022e366a39fbeb3368774211e02d1146248ca67dfc11`

**Impact.** Denial of creating selected repository names under the organization, and unbounded growth of the takedown index that every job reads. No confidentiality or integrity impact.

**Where.** `crates/supervisor/src/takedown.rs:61` in `handle` — CWE-20

**What.** Source: the names in a newly opened legal issue. The handler skips the GitHub action for a name that does not exist (takedown.rs:46-47), but it still records every referenced name in the index (takedown.rs:59-62). Sink: takedown.rs:61. The org's fork and create actions refuse any name the index contains (org_actions.rs:54, 74), and the check is case-insensitive (audit.rs:117-119). Any GitHub user can therefore block arbitrary future names under the organization from being created by the ellmender. The index also grows without limit, and it is read on each job start, org action and worker credential call. I checked takedown.rs and audit.rs at master tip bd0820d; the takedown code is unchanged.

**Exploit scenario.** An anonymous user opens a legal issue naming ellmender/some-project-name for a name the ellmender wants to fork into. The repository does not exist, so the action is skipped, but the name is recorded as held. Later fork and create requests for that name are refused with 'that name is under legal hold'.

**Preconditions.**

- A free GitHub account

**Fix (not verified).** Record only names that exist in the organization and were actually acted on. Keep non-existent names out of the index, and bound its size.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
.map(|r| TakedownEntry { repo: r.clone(), request: thread.url.clone(), at: ellmender_core::now_unix() })
```

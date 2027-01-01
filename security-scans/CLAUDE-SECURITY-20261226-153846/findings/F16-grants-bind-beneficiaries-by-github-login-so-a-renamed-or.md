# F16 — Grants bind beneficiaries by GitHub login, so a renamed or freed login hands the grant to whoever registers it

- Severity: MEDIUM
- Confidence: medium
- Category: Authorization Bypass Through User-Controlled Key
- Fingerprint: `v3:61aa27b52c33e202f0ca78a91c376fe81a6f3880c2242e38a349cfbe8965040b`

**Impact.** Another person spends the funder's budget on their own requests. The audit log names the login only, not the numeric id, so the change of owner is not visible in the grant record.

**Where.** `crates/supervisor/src/grants.rs:133` in `for_beneficiary` — CWE-639 (also CWE-290)

**What.** Untrusted source: the login of the author of any mention on a public thread (webhook.rs:46 keeps only user.login). Sink: for_beneficiary matches the stored, lowercased beneficiary logins (grants.rs:107, 131-133), and jobs.rs:60 calls it with post.author, so any mention by the current owner of that login spends the grant. Checked: grant acceptance never resolves a beneficiary to a numeric id. It only checks the login format (envelope.rs:260-263 and 272-274), and accept (grants.rs:334-434) does not look the login up. The numeric ids are used only for the funder binding (federation.rs:85-90). Gh::user_id exists (github.rs:250), so the codebase can resolve ids but does not. Preconditions to verify: a GitHub user who renames an account frees the old login for another user to register; the rename behaviour is GitHub's and was not checked against live data. Also CWE-290: Untrusted source: post user login taken from the webhook payload (webhook.rs:46) for any mention. jobs.rs:60 calls for_beneficiary with that login, and grants.rs:131-133 lowercases it and compares it with stored beneficiary logins. Beneficiaries are stored as logins (grants.rs:107, envelope.rs:93-94); no numeric GitHub id is stored or compared on this path. docs/THREAT_MODEL.md line 25 claims that only posts by the beneficiary login can spend a grant. GitHub releases a login when its account is renamed or deleted (external policy, not verified here). The numeric-id binding in federation.rs:85-89 applies only when funder_secret is set, and it governs cloud role assumption only; it does not stop job starts or LLM spend. The webhook payload carries user.id, which the code does not record.

**Exploit scenario.** A funder names beneficiary alice. Alice later renames her account. Another person registers the freed alice login and mentions the ellmender on a public thread, and the job is paid from the funder's grant.

**Preconditions.**

- The beneficiary renames or frees the login (GitHub behaviour to verify)
- The funder named that login

**Fix (not verified).** Resolve each beneficiary to its numeric GitHub id when the grant is accepted, store it with the grant, and match the post author's user.id from the webhook payload instead of the login. Also CWE-290: Resolve each beneficiary to its numeric GitHub id when the grant is accepted, store it, and compare it with user.id in the webhook payload.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
self.select(|g| g.beneficiaries.contains(&login)).await
```

# F37 — Grant record is written with an overwriting upsert after a racy existence check, so concurrent submissions of one grant id replace the public record

- Severity: LOW
- Confidence: high
- Category: Time-of-check Time-of-use (TOCTOU) Race Condition
- Fingerprint: `v3:0424b0a5cc65bcba7775091e7688719f29afb845875462c178f22d629d000487`

**Impact.** Integrity of the public audit record of funding (who pays, for whom, which budget) can diverge from the grant in force. A revoked grant can be revived by an in-flight duplicate of the same submission. The effect is confined to grants the attacker chose the id for; no third-party record or data is exposed.

**Where.** `crates/supervisor/src/audit.rs:57` in `write` — CWE-367

**What.** Input: POST /v1/grants (grants.rs:275) takes an envelope from any signed-in GitHub user (sign-in requests no OAuth permissions, signin.rs header). The envelope is opened with the public supervisor key and the grant id in its authenticated header is accepted as any 16-64 hex string (envelope.rs:291), so the submitter chooses it. accept() (grants.rs:334) checks the store (:353) and the audit repo for grants/&lt;id>.md (:358), then runs slow network steps (:361-370: starting point, AWS/GCP federation, identity introspection). It then calls audit::write (grants.rs:386), which reads the blob sha (audit.rs:56) and PUTs with that sha (audit.rs:57), replacing any existing file. Two same-id submissions in flight both pass :358; the later audit write overwrites the earlier record, and only the store insert (grants.rs:113, Expect::Absent, atomic in store.rs) decides which grant is stored. So the public record can show a rejected submission's beneficiary, budget or funding identity while a different grant is in force. A revocation (grants.rs:487 removes the store item) that lands between the pre-check and the late write is undone, because the late insert succeeds. The lead's cross-tenant concern holds: a victim's id is 128 random bits from crypto.getRandomValues (site/envelope.js:30-31, :53), it is unknown before the victim's record exists, and after that the pre-check at grants.rs:358 blocks. The create path should use the create-only helper, which the code's own comment and write_record (audit.rs:49-51) describe, but it uses audit::write. The docs say the opposite: THREAT_MODEL.md:25 claims a grant id is accepted once, ever, and that its record must not exist yet. Checked: insert and store gating are atomic (file store under mutex, store.rs:171-184); the revoke note (grants.rs:493) is the only other writer of this path and it runs only after a stored grant exists.

**Exploit scenario.** A signed-in GitHub user with their own valid provider credentials seals two envelopes with the same chosen 32-hex grant id and submits both at once. Both pass the audit pre-check. The second audit write replaces the first record, and the store keeps whichever insert succeeds first. The public grants/&lt;id>.md then describes a submission that was rejected, and a grant in force may disagree with it. A revoke that lands during the window is undone by the late insert.

**Preconditions.**

- A GitHub account that can sign in (no permissions needed)
- Valid credentials for a supported provider so that introspection succeeds
- Two concurrent POST /v1/grants requests with the same grant id that overlap the network steps

**Fix (not verified).** Create the grant record with a create-only write (sha absent, treat an existing file as a rejection) instead of audit::write, and do not let a rejected submission write anything. Alternatively re-check the record and the store after the network steps and before the write. Make the store insert the commit point, and write the public record only after it succeeds, or roll it back.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
let url = gh.write_file(&repo, path, content, message, sha.as_deref()).await?;
```

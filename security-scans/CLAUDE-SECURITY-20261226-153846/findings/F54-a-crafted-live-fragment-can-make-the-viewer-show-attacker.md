# F54 — A crafted #live= fragment can make the viewer show attacker-controlled live transcript content for a job the attacker funded

- Severity: LOW
- Confidence: medium
- Category: Insufficient Verification of Data Authenticity
- Fingerprint: `v3:6a01550b7b8236a775ad2f3eec9e1b768cc663cd7db456ceb075940139284427`

**Impact.** Integrity of what a viewer sees for a job the attacker funded: a fabricated ellmender transcript presented as the job's live record. Denial of the live view for a grant whose id the attacker knows. No funder credential or secret is disclosed to the attacker.

**Where.** `viewer/app.js:220` in `keepHandedOver` — CWE-345

**What.** The untrusted source is the URL fragment #live=&lt;grant>.&lt;token>, which any visitor or link sender controls; handedOver() (viewer/transcript.js:114-117) accepts any 16-64 hex grant id and any 64 hex token. The sink at line 220 stores that pair under ellmender-live-&lt;grant> without checking that it belongs to the job being viewed. Later, showJob reads the token by record.grant_id (app.js:242, LiveBucket built at 226) and polls the bucket with it (app.js:243, 258-267), then calls log.clear() and log.add({...part, live: true}), which replaces the published transcript with the bucket objects. The supervisor's /live handler (crates/supervisor/src/grants.rs:509-520) returns access only to the bucket of the grant whose live token matches, so an attacker's own token opens the attacker's own bucket. Checked: the DOM sinks render these parts as text, so this is content spoofing rather than script injection. Not settled by running code: that a victim's browser shows the spoofed transcript as described, which needs a live test. Also checked: the grant's identity is not confirmed against the bucket anywhere in the viewer, and there is no check that the stored token is the one the funding page handed over.

**Exploit scenario.** The attacker submits a grant with their own Google Cloud project, so a live bucket exists there. They run a job paid by that grant and read their own live token from their browser storage. They send a victim the viewer URL for that job with #live=&lt;attacker grant>.&lt;attacker token> appended. The victim's viewer stores the token and shows the attacker-written objects in the attacker's bucket as that job's transcript, in place of the published one, under a label saying it is live for the funder. Using a victim's known grant id with a wrong token, the attacker can also make the viewer delete that grant's stored token (app.js:272), which removes the victim's live view.

**Preconditions.**

- The attacker has a Google Cloud account and a grant that creates a live bucket, and has paid for a job
- The victim must open the attacker's crafted viewer link in a browser with JavaScript enabled
- The viewer must be the GitHub Pages viewer (the origin where localStorage is kept)

**Fix (not verified).** Use a fragment token only when it was handed over by the funding page for this grant and job, for example with a nonce or by checking that the live bucket matches the job's record. Otherwise ignore the fragment. Also tie the live bucket to the grant named in the record, and show live content with a visible source label that says it is not checked against the published transcript.

**Verification.** 2 of 3 verifiers confirmed the flaw.

**Code.**

```
localStorage.setItem(liveKey(live.grant), live.token);
```

# F33 — Any commenter can plant the bot's funding-instruction marker and silence the notice for a chosen login in a thread for 24 hours

- Severity: LOW
- Confidence: high
- Category: Insufficient Verification of Data Authenticity
- Fingerprint: `v3:69d2d6b56015d346328a9e1cfa98e7aee52b27803258808ada464a4f8998f941`

**Impact.** Denial of a reply to one user in one thread, for a day, repeatable. No confidentiality or integrity impact.

**Where.** `crates/supervisor/src/jobs.rs:92` in `explained_recently` — CWE-345 (also CWE-807)

**What.** Untrusted source: the body of any comment in the thread (github.rs:277-281, all authors). Sink: jobs.rs:92 treats any comment whose body contains the login-specific marker `<!-- ellmender:funding-instructions:{login} -->` (jobs.rs:42-44) as the bot's own notice, with no check that the author is the bot. Path: a non-grant user mentions the bot (jobs.rs:61-62), explained_recently returns true, and the funding instructions at jobs.rs:63-64 are not posted. An attacker who posts a comment with a victim's marker in a public thread therefore suppresses the funding guidance for that victim in that thread for a day. Impact is limited to a notice being withheld, so LOW. Open point: none on the code path; the practical effect is small because the victim can still find the funding page. Also CWE-807: Untrusted source: the body of any comment in a public thread, fetched by Gh::thread, which keeps each comment's author (crates/core/src/github.rs:267-297). Sink: jobs.rs:92 treats any comment whose body contains the login's funding marker, posted within the last 86400 s, as proof that the notice was already given, and never checks that the comment was written by the bot. The only caller is on_post (jobs.rs:62), so a match makes on_post return without the funding comment (jobs.rs:62-66). Grep shows the marker is read nowhere else. Point 3 is settled: any GitHub account that can comment on a public org thread can post it. Point 4 is settled as weak: the attacker silences one bot reply for one login for a day, and no data, grant, budget or job is involved. Checked: the webhook drops bot-authored posts (webhook.rs:65) but does not filter the thread's history; only thread.comments is searched, not the opening body; the timestamps come from GitHub, so the window cannot be moved.

**Exploit scenario.** An attacker posts a comment that contains the marker for a victim's login in a thread. When the victim mentions the bot there without a grant, the bot stays silent for 24 hours, so the victim does not learn how to fund the work.

**Preconditions.**

- A GitHub account
- The victim's login and a thread where the victim mentions the bot

**Fix (not verified).** Match the marker only on comments whose author is the bot's login, and consider keying the dedupe on the bot's own stored record instead of comment text. Also CWE-807: In explained_recently, count only comments whose author is the bot's own login (cfg.bot_login, the same value webhook.rs:65 compares against), and match the marker only in those.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
thread.comments.iter().any(|c| c.body.contains(&marker) && now - posted_at(c) < 86400)
```

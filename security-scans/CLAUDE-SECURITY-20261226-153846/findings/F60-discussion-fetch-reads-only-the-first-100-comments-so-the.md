# F60 — Discussion fetch reads only the first 100 comments, so the funding-notice dedupe misses later notices and the bot repeats them on every mention

- Severity: LOW
- Confidence: medium
- Category: Improper Restriction of Excessive Authentication Attempts
- Fingerprint: `v3:5a083712f744c38969352cf7881dff9d69c55fa3fb412cb2e1eafe5012abee2c`

**Where.** `crates/core/src/github.rs:306` in `thread` — CWE-799

**What.** Untrusted source: any user's mention on a discussion. Sink: github.rs:306 limits the GraphQL connection to the first 100 top-level comments, and jobs.rs:92 (explained_recently) checks only the comments it receives. The bot posts its funding notice as a new top-level comment (github.rs:349-356, addDiscussionComment). Once a discussion has more than 100 top-level comments and the notice falls beyond the first 100, the dedupe finds nothing and the bot posts the notice again on each mention by a non-grant user. The same limit applies on issues at 3000 comments (github.rs:284). Impact is bot spam plus one extra GraphQL mutation per mention, so LOW. Open point: I assumed the connection returns the oldest comments first, which I did not verify against the GitHub API; if the order is different, the effect changes.

**Preconditions.** None stated.

**Fix (not verified).** Page through all comments of the discussion before the dedupe, or record the last notice time in the bot's own stored state, not in thread text.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
comments(first:100){nodes{id databaseId body createdAt author{login}
```

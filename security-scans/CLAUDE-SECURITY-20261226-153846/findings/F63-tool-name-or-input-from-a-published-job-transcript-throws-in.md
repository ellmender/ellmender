# F63 — Tool name or input from a published job transcript throws in summarize(), cutting off rendering of that part of the job's log

- Severity: LOW
- Confidence: medium
- Category: Improper Handling of Exceptional Conditions
- Fingerprint: `v3:d5e380737628866a2114e25af9f394d4646d0b60b32fea6e4675147900ca5ee6`

**Impact.** Integrity and availability of the public display of one job's transcript. Not code execution, and no data is exposed beyond what is already published. The effect is bounded to one part of one job's page.

**Where.** `viewer/transcript.js:163` in `summarize` — CWE-248

**What.** Untrusted source: the tool_use name and input in a job's transcript part. The worker journals the model's tool name verbatim before any check (crates/worker/src/main.rs:239-282 for the API path; crates/worker/src/codex.rs:122-130 and 428-432, where the MCP bridge forwards any tools/call name without checking it against the advertised list). Parts are published as raw JSON (crates/core/src/transcript.rs:41-43, crates/worker/src/journal.rs:256-270). Sink: transcript.js:163 indexes an object literal with the untrusted name and calls the result with `?.()`. For name `__proto__` the lookup yields Object.prototype, which is not callable, so the call throws a TypeError. For `__defineGetter__` or `__defineSetter__` the call with no argument throws too. A name that is not a tool but whose input has an object field with a non-callable own `toString` (e.g. command: {"toString":1}) makes String(line) at transcript.js:164 throw, since ToPrimitive then fails. The exception is not caught on the way up: app.js:159 (Log.call) -> app.js:103-107 (forEach, no try) -> transcript.js:101-103 (onPart; `next` is advanced before onPart, so the next poll resumes after the failed part) -> app.js:286 and 316-322 (caught; the page shows the error banner). Result: the rest of that one part's entries are not shown on that job's page, and the page shows an error. The string is never parsed as HTML: fold() places `what` in a text node (markdown.js el()), so this is not script injection. Open points, not settled: whether the model or the Codex CLI ever emits a tool name that is not advertised (the Codex CLI is an external binary; I did not confirm it). A job whose input contains such an object still needs the model to output it, which in practice means prompt injection; the threat model lists malicious beneficiaries and contributors as in scope and says every transcript is published. Checked: summarize() has one caller (app.js:159); other lookups in app.js (names\[kind\[1]] at app.js:60) are keyed by a regex limited to three values, so they are safe.

**Exploit scenario.** A malicious beneficiary, or a contributor whose text the agent reads, uses prompt injection to get the model to emit a tool call named \_\_proto\_\_ (or with an input object that has a non-callable toString). The worker journals and publishes it. A visitor to that job's viewer page sees the rest of that part of the log missing and an error banner, so the public record shows a partial account of what the agent did.

**Preconditions.**

- The attacker can steer the model's tool-call output (prompt injection through a request or a repository the agent reads), or the model emits an unadvertised tool name
- The job's transcript is published, which the threat model says is always the case
- A visitor opens that job's viewer page

**Fix (not verified).** Look names up with an own-property check (Object.hasOwn or a Map) so inherited keys never resolve, and coerce every summary value to a primitive string before use. Also wrap each entry's rendering in try/catch so one malformed entry cannot abort the rest of a part.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
}[name]?.() ?? (i.action ? [i.action, i.upstream ?? i.name ?? i.repo].filter(Boolean).join(" ") : JSON.stringify(i));
```

# F69 — Codex path publishes results of calls the model had not yet seen before an external effect

- Severity: LOW
- Confidence: low
- Category: Exposure of Sensitive Information to an Unauthorized Actor
- Fingerprint: `v3:0dc55737d2ce8f7181a61cf65ec0b381d9251ced871ee1c6cc4a1b0cf07b7143`

**Impact.** Private information returned by an earlier call of the same turn is published to the public transcript and cannot be removed by redact_info. The impact is bounded: the sandbox and proxy hold no secrets, and the GitHub token covers public repositories.

**Where.** `crates/worker/src/codex.rs:443` in `serve_call` — CWE-200

**What.** Source: tool results from earlier calls in the same Codex turn. Sink: flush at line 443 publishes every journal entry before an external-effect call, including results the model did not see when it decided that call. The non-Codex loop avoids this with flush_before(decision+1) (main.rs:271-274, whose comment says so), and it limits the finish acknowledgement when a turn had other calls (main.rs:306-308). The Codex path does neither: serve_call's finish branch acknowledges journal.len() (codex.rs:457-459). Journal.rs states that a published entry cannot be redacted afterwards. Not settled: whether Codex issues several tool calls in one turn (parallel tool calls). The bridge serialises calls, but it does not stop the model from deciding them together. I could not run Codex to check.

**Exploit scenario.** In one Codex turn the model issues read_file of a file with personal data and then github POST of a comment. The first result is published by the flush before the POST, before the model has seen it, and redact_info can no longer remove it.

**Preconditions.**

- Codex issues more than one tool call in one turn, with an external-effect or finish call after a call that returns private information
- That information is not otherwise public

**Fix (not verified).** In serve_call, flush only up to the decision entry of the current turn (as flush_before does in the non-Codex loop), and acknowledge only up to that point unless the call is the only one in its turn.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
journal.flush(sup).await?;
```

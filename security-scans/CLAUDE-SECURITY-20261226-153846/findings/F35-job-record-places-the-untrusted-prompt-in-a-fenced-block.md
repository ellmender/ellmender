# F35 — Job record places the untrusted prompt in a fenced block that its text can close, so it renders attacker markdown in the audit repository

- Severity: LOW
- Confidence: high
- Category: Improper Encoding or Escaping of Output
- Fingerprint: `v3:4a4e74aa99c902dfce09cf829eca3297fd1e972745349b2cb1b28ab3285de2e8`

**Impact.** Org-branded markdown content (fake sections, phishing links) inside the public audit record, and possible confusion for reviewers of the record.

**Where.** `crates/supervisor/src/jobs.rs:348` in `start_inner` — CWE-116 (also CWE-1427)

**What.** Source: the thread text, which any commenter writes and which render_thread puts into user_prompt. Sink: record_md (lines 345-353) interpolates user_prompt into a five-backtick fence without escaping, and write_record (audit.rs:49-52) publishes it as record.md in the public audit repository under the App's identity. A line of five or more backticks in the text closes the fence under CommonMark, and the text after it renders as ordinary markdown (headings, links, images). The record is still the verbatim text in the raw file. Requires a beneficiary to mention the bot on a thread the attacker has commented on. The impact is limited to presentation in the audit record. Also CWE-1427: start_inner puts the user prompt inside a five-backtick fence in record.md, and that record is committed to the public audit repository before the job acts (jobs.rs:354). A line holding five or more backticks, which the attacker can place in any thread text, closes the fence under CommonMark. The following attacker text then renders as normal Markdown, outside the verbatim block, and can look like part of the supervisor's record, for example a fake job-facts block. The system prompt tells later jobs to read past record.md files as the request history (crates/core/src/prompt.rs system_prompt), so forged content can persist. The raw file still contains the attacker's text, and no secret is involved, so the impact is limited to the integrity and readability of the audit record. Reaching this sink needs the same trigger as the opening-post finding: a funded user must mention the bot in the attacker's thread.

**Exploit scenario.** An attacker writes a thread post with a line of backticks, then text formatted as a supervisor record. A funded user mentions the bot there. The audit record then shows the forged text outside the verbatim block, and a later job that reads the record as history may treat it as real.

**Preconditions.**

- A public comment on a thread that a beneficiary later mentions the bot in

**Fix (not verified).** Use a fence longer than any backtick run in the text, or escape the text, or render it as a blockquote or indented block. Also CWE-1427: Choose a fence longer than any backtick run in the text, or indent the prompt, or escape it. Compute the fence from the content instead of fixing five backticks.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

``````
```json\n{}\n```\n\n## User prompt (verbatim)\n\n`````text\n{user_prompt}\n`````\n\
``````

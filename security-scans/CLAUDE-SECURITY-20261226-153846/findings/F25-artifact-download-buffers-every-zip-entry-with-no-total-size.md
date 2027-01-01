# F25 — Artifact download buffers every zip entry with no total size or entry-count bound, so a small artifact can expand to gigabytes before any check

- Severity: MEDIUM
- Confidence: medium
- Category: Uncontrolled Resource Consumption
- Fingerprint: `v3:fb13f91daadd19eb3a94e56a7126b914873df23f483f31e6138dfb1276441a08`

**Impact.** Out-of-memory termination of the tasks service, which also handles the minute tick and other tasks, for as long as the artifact persists. Availability impact only.

**Where.** `crates/supervisor/src/dists.rs:99` in `download` — CWE-409

**What.** Untrusted source: the build output of a dispatched run, which runs the project's own code from the requested commit (dists.yml:30-38, npm.yml:33-57), and the worker's publish request (worker_api.rs:303 reaches org_actions::execute). Sink: download keeps every non-directory zip entry in memory, each read up to max_file (100 MB for PyPI, 32 MB for npm), and pushes it into out (dists.rs:100) with no count or total limit. The compressed artifact is capped at 120 MB (pypi.rs:33), but DEFLATE of repetitive data reaches about 1000:1, so a few megabytes can expand to gigabytes. The count and name checks run only after download returns (pypi.rs:239, npm.rs:294-296). Open point: the supervisor's memory limit is not visible here (Cloud Run memory variable, Lambda memory setting); nothing was run.

**Exploit scenario.** A job's worker requests publish for a build whose output holds many large, highly compressible files. The supervisor allocates each entry in full before any check and runs out of memory; the retried task repeats the allocation while the artifact (14-day retention) exists.

**Preconditions.**

- A funded job whose worker requests publish_pypi or publish_npm for a build whose output the attacker shaped (malicious project code, or a prompt-injected worker)

**Fix (not verified).** Bound the total decompressed size and the number of entries in download, check the entry count and names before reading any entry, and stream entries that are not needed.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
let bytes = read_limited(entry, max_file, &filename)?;
```

# F65 — Sealed worker reports carry no counter, so a captured report can be replayed to re-run org actions and roll back usage

- Severity: LOW
- Confidence: medium
- Category: Authentication Bypass by Capture-replay
- Fingerprint: `v3:a407225cd39c80974e19636a409f6ff79fb8475fb84a82ce1f2c0d2d76db2ab0`

**Impact.** Repeated execution of org actions the worker had already requested, each through the same policy checks. Remaining per-job org-action slots are consumed, which can block later legitimate actions. The job's recorded usage is rolled back until the next honest report, which delays the over-budget stop. There is no confidentiality impact and no new action content.

**Where.** `crates/supervisor/src/worker_api.rs:288` in `report_inner` — CWE-294

**What.** Untrusted source: the sealed body of a worker report, which a party can replay if it holds its plaintext. Dangerous sink: report_inner accepts any report that opens under the attempt's w2s key and applies its cumulative usage and org actions again. The only check is AEAD authentication over the job id (seal.rs:155-164, worker_api.rs:278). Replaying an old report sets j.usage back to an older cumulative value (worker_api.rs:288, state.rs:130) and reserves fresh org-action slots, so the actions in it run again (worker_api.rs:289-290, 303). The replay gives no key and no new content: the replayed actions are the ones the worker already requested, they are capped by max_org_actions_per_job, and they pass the same execute() policy checks. Open point, which is why confidence is MEDIUM and severity LOW: an attacker must hold the plaintext of a worker-to-supervisor report from the same attempt, while the job is running. I checked the ways to get that plaintext and found none for an untrusted party. The worker uses the default reqwest client with no custom roots or disabled verification (crates/worker/src/main.rs:68). The supervisor URL must be https (crates/supervisor/src/config.rs:146), and release builds can pin it (crates/worker/src/main.rs:84-85). The worker image has a dm-verity root pinned through PCR4 (deploy/worker-image/README.md:25-27), so the funder cannot alter the worker to read or log its traffic. Concurrent replays cannot exceed the cap: jobs::update saves with a version check (jobs.rs:199-209) and the store enforces it as a compare-and-swap (store.rs:175-177). The same missing counter sits on the sealed credentials and sandbox requests, but a replay there gives no disclosure or power that I could find: replace_sandbox acts only when the lost number equals the current one (jobs.rs:479). Scope note: the scan root is f421214, but master is 9a91ecf, six commits ahead. Commit bd0820d, in master's history, adds a per-proxy report number (crates/worker/src/supervisor.rs:98-99 at bd0820d) and skips reports whose number was already booked (report_inner at bd0820d). On master the org-action replay is therefore closed for numbered reports. I did not audit master beyond that change.

**Exploit scenario.** An attacker who can read the plaintext of one sealed progress report from a running job's proxy re-sends that ciphertext to /v1/worker/report at any later time before the job finishes. The supervisor accepts it, rolls j.usage back to the older value, and re-executes the org actions in that report until max_org_actions_per_job is used up. This needs the TLS plaintext of the worker connection, which the design does not give to any untrusted party.

**Preconditions.**

- The attacker holds the plaintext of a worker report from the same attempt (TLS plaintext of the worker-to-supervisor connection, or equivalent access to the worker process)
- The job is still running and its proxy session has not been replaced
- The replayed report's org actions still fit in the remaining slots

**Fix (not verified).** Put a per-attempt counter or sequence number inside the sealed Report. Accept a report only if its number is greater than the last booked one, or re-send the stored ack for a repeat, as the later commit bd0820d does. Do not let a report lower the cumulative usage. Apply the same counter to sealed credentials and sandbox requests, where it is hardening only.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
j.usage = report.usage.clone();
```

# Claude Security results

- Scanned: `ellmender-scan-f421214`
- Mode: Scan codebase
- Commit: `f4212147d619737e67f2bd0c654dcd168f402d42`
- Branch: none (a detached checkout)
- Effort: `medium`
- Report written: `2026-12-26T20:11:53+00:00`
- Researchers: 90 of 90 returned
- Findings: 70 (0 CRITICAL, 4 HIGH, 24 MEDIUM, 42 LOW)
- Verification status: **verified**

## Coverage

The scan covered the whole repository at commit f421214 (a detached worktree of master), 152 tracked files, at medium effort with the attack-surface focus: production code an attacker can reach was the target, and test files, fixtures, vendored code and generated code were read as background only.

The inventory split the tree into 22 components, each with its own researcher, 90 researchers in all. All 90 returned a reading. Their components are: the supervisor (grant API, webhooks and tasks, sign-in, worker API, jobs, publishing, platform config, Terraform for AWS and GCP); the worker (sandbox, egress, agent tools, attestation, worker image); the core crate (attestation, policy and LLM, grant crypto, GitHub and live transcripts); the funding site; the viewer; and the build pipeline, CI workflows and GitHub Terraform.

Deliberately not examined, and why:
- `viewer/vendor` (vendored marked Markdown library): third-party code, scanned only where `viewer/markdown.js` uses it.
- `docs`: prose documentation, read only as design context.
- `tests/js` and `tests/lambda`: unit tests and a mock Lambda runtime, background only.
- `README.md`, `LICENSE` and `Cargo.lock`: prose and a lockfile with no code.

Completeness: every top-level directory on the list (15 in all) was either scanned, in whole or in part, or set aside as above; none was left unaccounted for.

Research coverage: the researchers' own accounts cover 137 tracked files inside the components, of which 130 were read to a conclusion and 7 were under declared not-reached paths. No file was left unaccounted for. The not-reached paths are mostly grep-only reads of large files (for example `crates/core/src/sigv4.rs`, `crates/core/src/chatgpt.rs`, `crates/worker/src/attestation.rs`, the sandbox server and client, `crates/supervisor/src/grants.rs`). Their own accounts say so. Files outside every component are the skipped areas above plus root files no component claims.

An agent looked at the list of commits that read like past security fixes and named no area for a further look.

Verification: the adversarial panel took one verification run over 70 candidates, 127 rounds, with none pending and none lost. Every candidate reached a complete panel judgement. Two of the six groups of findings that the panel judged to be one flaw could not be used, so they were not joined. Four candidates the panel did not keep would have been kept without the verifiers' answers that cite the project's own documents, `docs/THREAT_MODEL.md:37`, `docs/FUNDER_GUIDE.md:21-23` and `prompts/constitution.md:15`. The panel lowered the severity of several findings.

The later research stages were not run in full: 71 places that researchers noted as possible flaws were not given a follow-up researcher, and the scan followed up at most 60 of them, the gravest first.

From the scan's records:

- Some findings in this report may describe the same flaw: the scan could not rule that out for all of them.
- 4 candidate(s) that the panel did not keep would have been kept without the verifiers' answers that cite the project's own documents: docs/THREAT_MODEL.md:37, docs/FUNDER_GUIDE.md:21-23, prompts/constitution.md:15.
- No follow-up researcher was sent to 71 of the places that researchers noted as possible flaws. The scan follows up at most 60, the gravest first, and nothing that its last research stage notes. Where, the gravest first: deploy/terraform/github/files/dists.yml:10, crates/supervisor/src/signin.rs:30, crates/core/src/seal.rs:155, crates/core/src/github.rs:136, crates/core/src/live.rs:43, crates/core/src/transcript.rs:48, crates/core/src/transcript.rs:62, crates/core/src/github.rs:457, crates/core/src/github.rs:196, crates/worker/src/main.rs:119, crates/worker/src/storage.rs:152, crates/supervisor/src/config.rs:124, crates/supervisor/src/store.rs:326, deploy/worker-image/gcp.Dockerfile:3, .github/workflows/pages.yml:6, crates/supervisor/src/config.rs:48, .gitignore:14, crates/supervisor/src/takedown.rs:64, crates/core/src/github.rs:23, deploy/terraform/github/files/dists.yml:56, and 51 more. For a closer look, run a new scan of that code alone.

## Findings

| | Severity | Confidence | Finding |
|---|---|---|---|
| [F1](findings/F01-github-tool-lets-a-job-write-a-repository-s-default-branch.md) | HIGH | high | github tool lets a job write a repository's default branch directly through REST contents and git refs endpoints |
| [F2](findings/F02-pypi-and-npm-build-and-publish-actions-accept-any-ref-so-a.md) | HIGH | high | PyPI and npm build and publish actions accept any ref, so a release can be built from an unreviewed non-default branch commit |
| [F3](findings/F03-worker-binary-from-the-mutable-latest-release-is-executed.md) | HIGH | medium | Worker binary from the mutable latest release is executed with no digest or signature check, outside the attestation |
| [F4](findings/F04-lambda-execution-roles-trust-the-lambda-service-without-an.md) | HIGH | low | Lambda execution roles trust the Lambda service without an aws:SourceAccount condition, so a function in another account could run with the http or tasks role |
| [F5](findings/F05-aws-nitrotpm-evidence-is-not-bound-to-the-launched-instance.md) | MEDIUM | high | AWS NitroTPM evidence is not bound to the launched instance or funder account, so any Nitro VM running the public worker AMI can claim a job's proxy or sandbox slot |
| [F6](findings/F06-unauthenticated-post-task-in-server-mode-lets-any-client.md) | MEDIUM | high | Unauthenticated POST /task in server mode lets any client start jobs on any grant, publish packages and place takedowns |
| [F7](findings/F07-one-signed-in-account-can-exhaust-the-global-grant.md) | MEDIUM | high | One signed-in account can exhaust the global grant-submission limit and block every funder from submitting grants |
| [F8](findings/F08-archive-org-action-can-archive-any-non-reserved-organization.md) | MEDIUM | high | Archive org action can archive any non-reserved organization repository, including ones outside the job's scope and under legal hold |
| [F9](findings/F09-any-github-user-s-mention-drives-a-full-thread-fetch-up-to.md) | MEDIUM | high | Any GitHub user's mention drives a full thread fetch (up to 31 API calls) before the grant check, draining the installation API quota |
| [F10](findings/F10-on-post-lets-any-public-mention-make-the-bot-act-and-comment.md) | MEDIUM | high | on_post lets any public mention make the bot act and comment in reserved repositories (audit, transcripts, ellmender source) |
| [F11](findings/F11-grant-budget-is-read-but-not-reserved-so-concurrent-jobs.md) | MEDIUM | high | Grant budget is read but not reserved, so concurrent jobs each receive the full remaining budget |
| [F12](findings/F12-pypi-project-binding-compares-pep-503-names-so-a-repo-whose.md) | MEDIUM | high | PyPI project binding compares PEP 503 names, so a repo whose name differs only in separators publishes into another repo's project |
| [F13](findings/F13-the-public-proposals-intake-repository-is-not-reserved-so.md) | MEDIUM | high | The public proposals intake repository is not reserved, so worker tokens get write access to it |
| [F14](findings/F14-unpublished-llm-usage-is-dropped-when-the-supervisor-stops-a.md) | MEDIUM | medium | Unpublished LLM usage is dropped when the supervisor stops a job at its deadline, so the grant ledger never records it and the grant's LLM cap can be exceeded |
| [F15](findings/F15-thread-comments-are-placed-in-the-prompt-without-escaping-so.md) | MEDIUM | medium | Thread comments are placed in the prompt without escaping, so a comment can close the untrusted wrapper and forge posts |
| [F16](findings/F16-grants-bind-beneficiaries-by-github-login-so-a-renamed-or.md) | MEDIUM | medium | Grants bind beneficiaries by GitHub login, so a renamed or freed login hands the grant to whoever registers it |
| [F17](findings/F17-shipped-worker-never-pins-its-supervisor-so-a-funder-can.md) | MEDIUM | medium | Shipped worker never pins its supervisor, so a funder can point an attested worker at a server of their own choosing |
| [F18](findings/F18-server-mode-without-ellmender-role-serves-an-unauthenticated.md) | MEDIUM | medium | Server mode without ELLMENDER_ROLE serves an unauthenticated /task route that accepts any task, and PORT moves the bind to all interfaces |
| [F19](findings/F19-one-legal-issue-makes-the-supervisor-issue-thousands-of.md) | MEDIUM | medium | One legal issue makes the supervisor issue thousands of GitHub API calls, exhausting the App installation rate limit |
| [F20](findings/F20-unauthenticated-task-route-is-merged-onto-the-public.md) | MEDIUM | medium | Unauthenticated /task route is merged onto the public listener when ELLMENDER_ROLE is unset |
| [F21](findings/F21-release-scope-is-every-public-repository-of-the-organization.md) | MEDIUM | medium | Release scope is every public repository of the organization, not the job's own repository, contrary to the stated per-fork binding |
| [F22](findings/F22-worker-tokens-can-read-and-change-draft-security-advisories.md) | MEDIUM | medium | Worker tokens can read and change draft security advisories, which hold private vulnerability reports |
| [F23](findings/F23-the-public-http-function-and-the-tasks-function-share-the.md) | MEDIUM | medium | The public HTTP function and the tasks function share the account's unreserved Lambda concurrency, so an anonymous flood can starve the tick and webhook processing |
| [F24](findings/F24-release-job-leaves-its-contents-write-token-in-the-checkout.md) | MEDIUM | medium | Release job leaves its contents:write token in the checkout, where build and test code can read it before the worker binary is published |
| [F25](findings/F25-artifact-download-buffers-every-zip-entry-with-no-total-size.md) | MEDIUM | medium | Artifact download buffers every zip entry with no total size or entry-count bound, so a small artifact can expand to gigabytes before any check |
| [F26](findings/F26-anonymous-live-transcript-route-reads-the-grant-store-on.md) | MEDIUM | medium | Anonymous live-transcript route reads the grant store on every request with no throttle, concentrated on one DynamoDB partition key |
| [F27](findings/F27-condensed-transcript-of-earlier-attempts-enters-the-kickoff.md) | MEDIUM | medium | Condensed transcript of earlier attempts enters the kickoff without an untrusted label |
| [F28](findings/F28-attacker-chosen-cose-payload-is-decoded-into-a-generic-tree.md) | MEDIUM | medium | Attacker-chosen COSE payload is decoded into a generic tree before the root pin and signature checks |
| [F29](findings/F29-unauthenticated-worker-hello-spends-the-funder-s-google.md) | LOW | high | Unauthenticated worker hello spends the funder's Google Cloud credentials before attesting the caller |
| [F30](findings/F30-chatgpt-funded-jobs-never-enforce-the-llm-budget-during-the.md) | LOW | high | ChatGPT-funded jobs never enforce the LLM budget during the run; only the deadline bounds spend |
| [F31](findings/F31-takedown-does-not-revoke-the-running-job-s-github.md) | LOW | high | Takedown does not revoke the running job's GitHub installation token, so a held repository stays writable to the worker until the token expires |
| [F32](findings/F32-publish-action-accepts-a-repository-under-legal-hold-from.md) | LOW | high | Publish action accepts a repository under legal hold from the job's stale scope list, so its build can be released to PyPI or npm |
| [F33](findings/F33-any-commenter-can-plant-the-bot-s-funding-instruction-marker.md) | LOW | high | Any commenter can plant the bot's funding-instruction marker and silence the notice for a chosen login in a thread for 24 hours |
| [F34](findings/F34-grant-validity-check-uses-unchecked-i64-subtraction-that.md) | LOW | high | Grant validity check uses unchecked i64 subtraction that wraps in release builds, letting a grant outlive the 90-day maximum |
| [F35](findings/F35-job-record-places-the-untrusted-prompt-in-a-fenced-block.md) | LOW | high | Job record places the untrusted prompt in a fenced block that its text can close, so it renders attacker markdown in the audit repository |
| [F36](findings/F36-takedown-index-records-names-of-repositories-that-do-not.md) | LOW | high | Takedown index records names of repositories that do not exist, so any GitHub user can block future repository names |
| [F37](findings/F37-grant-record-is-written-with-an-overwriting-upsert-after-a.md) | LOW | high | Grant record is written with an overwriting upsert after a racy existence check, so concurrent submissions of one grant id replace the public record |
| [F38](findings/F38-header-kid-echoed-unescaped-into-the-grant-rejection-log.md) | LOW | high | Header kid echoed unescaped into the grant-rejection log line |
| [F39](findings/F39-on-post-trusts-the-payload-s-author-to-pick-a-grant-and.md) | LOW | medium | on_post trusts the payload's author to pick a grant and start funded work, without any GitHub check |
| [F40](findings/F40-unauthenticated-worker-endpoints-return-backend-and-cloud.md) | LOW | medium | Unauthenticated worker endpoints return backend and cloud error text in 403 responses |
| [F41](findings/F41-git-ref-is-spliced-into-a-github-api-path-percent-encoded.md) | LOW | medium | Git ref is spliced into a GitHub API path; percent-encoded dot segments escape the commits path and reach any GET endpoint with the organization token |
| [F42](findings/F42-thread-taken-from-the-publish-task-sets-the-repository-and.md) | LOW | medium | Thread taken from the publish task sets the repository and thread for the bot's comment with no check against the organization |
| [F43](findings/F43-publish-pypi-writes-its-audit-record-to-a-payload-supplied.md) | LOW | medium | publish_pypi writes its audit record to a payload-supplied path, so dot segments and a fragment reach any contents path of an org repository |
| [F44](findings/F44-unauthenticated-live-route-logs-its-raw-url-id-which-can.md) | LOW | medium | Unauthenticated live route logs its raw URL id, which can carry newlines, when the store lookup fails |
| [F45](findings/F45-audit-dir-from-the-publish-task-is-spliced-unescaped-into-a.md) | LOW | medium | audit_dir from the publish task is spliced unescaped into a GitHub contents path, so the write can leave the audit repository |
| [F46](findings/F46-publish-pypi-uploads-the-artifacts-of-whatever-run-id-the.md) | LOW | medium | publish_pypi uploads the artifacts of whatever run id the task names, without the dispatch-time run checks |
| [F47](findings/F47-anonymous-delete-v1-grants-id-returns-backend-store-error.md) | LOW | medium | Anonymous DELETE /v1/grants/:id returns backend store error text in the 500 response |
| [F48](findings/F48-worker-routes-load-the-job-from-the-store-before-any.md) | LOW | medium | Worker routes load the job from the store before any attestation or session check, with no throttle, on the shared job partition |
| [F49](findings/F49-npm-publish-failure-text-echoes-package-json-dependency.md) | LOW | medium | npm publish failure text echoes package.json dependency names into a bot comment (link and mention injection) |
| [F50](findings/F50-anonymous-sign-in-is-limited-only-per-source-address-so.md) | LOW | medium | Anonymous sign-in is limited only per source address, so distributed sources get unlimited store writes and GitHub token-exchange calls |
| [F51](findings/F51-port-environment-variable-overrides-the-configured-listen.md) | LOW | medium | PORT environment variable overrides the configured listen address and binds all interfaces |
| [F52](findings/F52-listing-grants-reads-every-stored-grant-on-each-request-with.md) | LOW | medium | Listing grants reads every stored grant on each request, with no rate limit |
| [F53](findings/F53-live-transcript-read-token-persisted-in-localstorage-and-not.md) | LOW | medium | Live-transcript read token persisted in localStorage and not cleared by sign-out or revocation |
| [F54](findings/F54-a-crafted-live-fragment-can-make-the-viewer-show-attacker.md) | LOW | medium | A crafted #live= fragment can make the viewer show attacker-controlled live transcript content for a job the attacker funded |
| [F55](findings/F55-grant-rejection-returns-the-full-upstream-cloud-error-chain.md) | LOW | medium | Grant rejection returns the full upstream cloud error chain to the submitter |
| [F56](findings/F56-a-grant-revoked-during-job-admission-still-starts-a-job-that.md) | LOW | medium | A grant revoked during job admission still starts a job that revocation does not stop |
| [F57](findings/F57-fork-can-copy-an-upstream-that-is-under-legal-hold-when-the.md) | LOW | medium | Fork can copy an upstream that is under legal hold when the takedown left it public |
| [F58](findings/F58-worker-service-runs-unconfined-as-root-so-sandbox-commands.md) | LOW | medium | Worker service runs unconfined as root, so sandbox commands can write raw disks and enable swap on unencrypted storage |
| [F59](findings/F59-sdist-metadata-is-read-through-an-unbounded-gzip-decoder-so.md) | LOW | medium | sdist metadata is read through an unbounded gzip decoder, so a compression bomb ties up the publish task |
| [F60](findings/F60-discussion-fetch-reads-only-the-first-100-comments-so-the.md) | LOW | medium | Discussion fetch reads only the first 100 comments, so the funding-notice dedupe misses later notices and the bot repeats them on every mention |
| [F61](findings/F61-publish-pypi-comments-with-the-installation-token-on-a.md) | LOW | medium | publish_pypi comments with the installation token on a thread named by the task payload |
| [F62](findings/F62-funder-session-stays-valid-for-8-hours-after-sign-out-with.md) | LOW | medium | Funder session stays valid for 8 hours after sign-out, with no server-side revocation |
| [F63](findings/F63-tool-name-or-input-from-a-published-job-transcript-throws-in.md) | LOW | medium | Tool name or input from a published job transcript throws in summarize(), cutting off rendering of that part of the job's log |
| [F64](findings/F64-sandbox-git-clone-runs-outside-the-no-network-namespace-and.md) | LOW | medium | Sandbox git clone runs outside the no-network namespace and honours a global git config that bash can rewrite, so an insteadOf rule redirects the clone to an internal address |
| [F65](findings/F65-sealed-worker-reports-carry-no-counter-so-a-captured-report.md) | LOW | medium | Sealed worker reports carry no counter, so a captured report can be replayed to re-run org actions and roll back usage |
| [F66](findings/F66-process-wide-gcp-token-lock-is-held-across-network-token.md) | LOW | medium | Process-wide GCP token lock is held across network token minting, which unauthenticated hello requests can trigger repeatedly |
| [F67](findings/F67-finishing-a-job-deletes-its-thread-lock-without-checking-the.md) | LOW | medium | Finishing a job deletes its thread lock without checking the lock is still its own, so a stale finisher can free a newer job's lock |
| [F68](findings/F68-funding-page-fund-can-be-framed-by-other-sites-no-frame.md) | LOW | low | Funding page /fund/ can be framed by other sites: no frame-ancestors or X-Frame-Options header |
| [F69](findings/F69-codex-path-publishes-results-of-calls-the-model-had-not-yet.md) | LOW | low | Codex path publishes results of calls the model had not yet seen before an external effect |
| [F70](findings/F70-public-service-capped-at-one-instance-so-anonymous-flooding.md) | LOW | low | Public service capped at one instance, so anonymous flooding can delay grant revocations, sign-ins and webhooks |

## What was verified

**From the scan's records:** Reports that the researchers handed in: 210. Candidates (several reports can make one candidate): 127. Candidates confirmed by at least 2 verifiers: 75 (reported on their own: 70; listed under or merged into another finding: 5). Candidates left out since fewer than 2 verifiers voted to report them: 52. Candidates decided on two verifiers' votes, because those two settled the result: 84. If other text in this report gives a different count, use this one.

Researchers read the code and raise candidate findings. Independent verifiers then try to disprove each one from the code, one each on reachability, impact and defenses. Where two of them settle the result, a third vote is not needed, so 2 of 2 is a complete panel. The scan's agents are told to read the repository's code, and never to build, test or execute it. Take each finding as derived from reading, not as demonstrated.

The lens verifiers' votes do not confirm the text under Impact, Exploit scenario, Preconditions or Fix.

## Context for this scan

- This scan was given: `docs/ARCHITECTURE.md`; `docs/THREAT_MODEL.md`; `docs/OPERATOR_GUIDE.md`; `docs/FUNDER_GUIDE.md`; `README.md`; `prompts/constitution.md`; `deploy/worker-image/README.md`; `deploy/terraform/github/README.md`; `deploy/terraform/modules/supervisor-aws/README.md`.
- A wrong or outdated statement in what this scan was given can lower a flaw's severity, or keep the flaw out of the report.

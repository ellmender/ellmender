# F41 — Git ref is spliced into a GitHub API path; percent-encoded dot segments escape the commits path and reach any GET endpoint with the organization token

- Severity: LOW
- Confidence: medium
- Category: Path Traversal
- Fingerprint: `v3:269f3dabaed0224d6a0c4f536f0341a508f70dd68d1c733a07d6247bf3fdaf65`

**Impact.** An oracle over organization-private commit and blob ids, plus limited error text, using the organization installation token. Bounded, because the response channel is a 40-hex field.

**Where.** `crates/supervisor/src/org_actions.rs:192` in `resolve_ref` — CWE-22 (also CWE-20)

**What.** Source: git_ref from a BuildPythonDists or BuildNpmPackage action (org_actions.rs:88-90, 141-143). The check at line 191 rejects only '?', '#', space and the literal '..'. Gh::api builds the URL by string interpolation with no encoding (github.rs:196). The url crate, used by reqwest, treats '%2e%2e' as a double-dot segment, so a ref such as %2e%2e/%2e%2e/%2e%2e/%2e%2e/repos/&lt;org>/&lt;other>/commits/&lt;ref> resolves to a different API path. gh is state.gh(), an installation token with no repository restriction (github.rs:114-116), so the GET can reach any repository of the organization, including private ones. The attacker reads back the top-level sha of a 2xx JSON response (accepted by valid_sha at line 193, then echoed in the action detail at line 93 and in the sealed ack, worker_api.rs:312-316), and up to 500 characters of non-2xx bodies (github.rs:208, surfaced through the org action detail at org_actions.rs:308). Only GET is reached, so no writes. Not verified: that the url crate normalizes these segments (not run), and how GitHub answers the rewritten paths. Also CWE-20: Untrusted source: git_ref from the job. Dangerous sink: a GET to api.github.com with the supervisor's installation token, built by string concatenation. The check rejects only the literal dot-dot sequence, so percent-encoded dot segments or backslash segments survive. The url crate normalizes those into parent segments (WHATWG rules, not run here), so the job can reach other GET endpoints. Only GET is possible here. A success must carry a top-level 40-hex sha, otherwise the error text returns to the job. The leak is limited: one hex value per success, and a few hundred bytes of error body. The installation token has broad permissions, so this is a read oracle.

**Exploit scenario.** A job sends a git_ref of percent-encoded dot segments followed by another endpoint path, and reads the success or error back through the action result.

**Preconditions.**

- A funded grant (the beneficiary can trigger org actions)

**Fix (not verified).** Reject percent signs in git_ref and validate it with a strict ref-name pattern, and percent-encode path segments in Gh::api before building the URL. Also CWE-20: Reject any ref containing percent signs or backslashes, or validate it against git ref-name rules before building the URL, and percent-encode path segments.

**Verification.** 2 of 2 verifiers confirmed the flaw. F41: severity lowered from MEDIUM to LOW by the panel (confirming votes: LOW, LOW).

**Code.**

```
let commit = gh.get(&format!("/repos/{full}/commits/{git_ref}")).await.context("ref not found")?;
```

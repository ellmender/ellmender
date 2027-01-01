# F49 — npm publish failure text echoes package.json dependency names into a bot comment (link and mention injection)

- Severity: LOW
- Confidence: medium
- Category: Improper Encoding or Escaping of Output
- Fingerprint: `v3:a5403e25617860d3ca55efbeba4f0cccb4b907ec274ee6ad34f80d1fdb8728eb`

**Impact.** Bot-authored text with live https links and @mentions in public threads of the organization, which is a phishing vector under a trusted account. Integrity of bot messages only: no publish, no credential exposure, no code execution.

**Where.** `crates/supervisor/src/org_actions.rs:294` in `publish_npm` — CWE-116

**Also reached at.** Each finding below can have a fix and preconditions of its own, and nothing has checked them against this finding's. The flaw can affect you if the preconditions of any one of them fit you.

- F116 — `crates/supervisor/src/org_actions.rs:253` — CWE-116, LOW: PyPI publish failure text echoes build-chosen file names into a bot comment (markdown and mention injection)
    - Fix (not verified): Do not put build-chosen text into comments unescaped. Post a fixed message that names the failing file by its index, or log the detailed error and post only a sanitized summary. If the text must be shown, escape markdown and mentions (a code span with a fence longer than any backtick run, and no '@' that GitHub would resolve).
    - Preconditions: A PyPI token is configured for the index (org_actions.rs:106-111); The attacker holds a grant, which anyone can obtain by self-funding (proposals-README.md); The worker requests publish_pypi after a successful build; The crafted file name survives upload-artifact and the workflow

**What.** Untrusted source: the package.json inside the tarball that npm pack produces from the repository's own code (npm.yml:54-68). Dangerous sink: the Err arm formats {e:#} into a comment, and check_dependencies builds its message with the raw dependency key (npm.rs:145, Display, no escaping), which gh.comment then posts verbatim (core github.rs:345). Checked: check_dependencies runs in inspect before any upload (npm.rs:134, 299), and the name, semver and private checks (npm.rs:128-133) pass with attacker-chosen values that the package author sets. Open point: the worker's decision to request publish_npm is not settled by the code.

**Exploit scenario.** A user who funds their own grant opens a public issue in the proposals repository and mentions the bot. They point it at a repository whose package.json has the scoped name, a semver version, and dependencies {"`https://evil.example/login`": "file:x"}. After the build, the job requests publish_npm. The bot posts 'dependencies: `https://evil.example/login` is "file:x", which users cannot install' under its own account. GitHub renders the URL as a live link and the message reads as an official bot notice.

**Preconditions.**

- The npm token is configured (org_actions.rs:159)
- The attacker holds a grant, which anyone can obtain by self-funding (proposals-README.md)
- The worker requests publish_npm after a successful build
- The repository's package.json has the scoped package name and a semver version

**Fix (not verified).** Do not interpolate package.json values into comments unescaped. Post a fixed failure message, log the detailed error, or escape the text (a code span with a fence, and no live links or mentions) before it goes to gh.comment.

**Verification.** 2 of 3 verifiers confirmed the flaw. F49: severity lowered from MEDIUM to LOW by the panel (confirming votes: LOW, LOW).

**Code.**

```
format!("Publishing {}/{repo}@{sha} ([build]({run_url})) to npm as `{name}` failed: {e:#}", cfg.org),
```

**Merged into this finding.**

- PyPI publish failure text echoes build-chosen file names into a bot comment (markdown and mention injection) (LOW, CWE-116), `crates/supervisor/src/org_actions.rs:253`
  - Fingerprint: `v3:435c2afa8ab3bf7a250552b648286959de28df4208a6ba54819283af1eeb32b5`
  - Fix (not verified): Do not put build-chosen text into comments unescaped. Post a fixed message that names the failing file by its index, or log the detailed error and post only a sanitized summary. If the text must be shown, escape markdown and mentions (a code span with a fence longer than any backtick run, and no '@' that GitHub would resolve).

# F2 — PyPI and npm build and publish actions accept any ref, so a release can be built from an unreviewed non-default branch commit

- Severity: HIGH
- Confidence: high
- Category: Incorrect Authorization
- Fingerprint: `v3:060dcfdf9d152b0d2a6a660252a357d398e6be4a964ce6ae8d9a818b9b1cf7c8`

**Impact.** Malicious code published under the organization's PyPI or npm project names. A supply-chain attack on the organization's releases and on its forks and users.

**Where.** `crates/supervisor/src/org_actions.rs:90` in `execute` — CWE-863 (also CWE-862)

**Also reached at.** Each finding below can have a fix and preconditions of its own, and nothing has checked them against this finding's. The flaw can affect you if the preconditions of any one of them fit you.

- F73 — `crates/supervisor/src/org_actions.rs:239` — CWE-862, HIGH: PyPI and npm publication accepts a build of any branch or commit, with no tag, default-branch or review check
    - Fix (not verified): Publish only a commit that the release process can prove reviewed: require the sha to be a tag or a default-branch commit that passed the required checks, check the tag against the repository's protected tags, and record the provenance in the audit log. Keep the model's tagging rule as a code check, not prompt text.
    - Preconditions: A funded job (a grant from a funder, which a malicious funder can also provide to themselves); \[pypi] and/or \[npm] configured on the supervisor (non-default deployment setting); A repository in the job's scope whose project name matches the package name
- F72 — `crates/supervisor/src/org_actions.rs:279` — CWE-345, HIGH: Org action publishes npm (and PyPI) packages built from any commit of any in-scope repository, with no release provenance check
    - Fix (not verified): Publish only commits reachable from the repository default branch, or from a tag that matches the release naming, checked in code before dispatch and again before publish. Alternatively require explicit human approval per release, and restrict publishable repositories to an allow-list.
    - Preconditions: A funded grant whose beneficiary can mention the bot (GitHub sign-in, funder cloud and LLM accounts); A public, unreserved organization repository in the worker's scope; The model issues the build and publish org actions (soft control)

**What.** Source: git_ref is a model-chosen org action input (tools.rs:221-222 build_python_dists, and line 231 build_npm_package). Sink: resolve_ref (org_actions.rs:190-194) checks only characters and fetches /repos/&lt;full>/commits/&lt;ref>. Nothing checks that the commit is on the default branch or was reviewed. The sha is then dispatched to the dists repository, whose workflow checks out that exact sha (deploy/terraform/github/files/dists.yml, checkout ref lines 28-31 and 64-67). publish_pypi (line 113-114) and publish_npm (line 161) accept any valid full sha with a successful run. The checks in the publish path bind the project name and version to the repository, not the source commit (docs/ARCHITECTURE.md:187-193). Job content pushed to a non-default branch of an in-scope repository is allowed (tools.rs:282-306), so a job can build and upload it as the organization's project release. The same flow applies to npm at line 143. Unverified: the dists run and the upload were not executed, so whether attacker-authored artifacts pass the checks is inferred from the checks' description. Also CWE-862: Untrusted source: the job's requested ref (git_ref) and the repository contents it produced. Dangerous sink: build_python_dists and build_npm_package resolve the ref and dispatch a build, and publish_pypi and publish_npm upload with the org's PyPI or npm token (pypi.rs:239, npm.rs:279). Nothing in the supervisor checks branch membership, tags, merge state or review. A job can get an unreviewed commit three ways: a fork of an allowed upstream (org_actions.rs:58), a new repository (org_actions.rs:75), or a branch it writes itself. Three actions per job suffice: fork, build, publish. PyPI also accepts new files for an existing version and nothing here checks that the version is new on the index. Not settled: whether releasing unreviewed code is an accepted design risk, since the threat model relies on publication and the constitution; the code gives no check beyond names.

docs/THREAT_MODEL.md:48 could excuse this flaw. The scan took that into account and reports it anyway: It names model judgment as a remaining defence against a bad release, while the publish path has no code check on the source commit's branch or review state, so the doc does not back up the code's release gate.

**Exploit scenario.** A beneficiary's job pushes a branch with malicious package code to an in-scope public repository. It then requests build_python_dists with that branch as ref, and publish_pypi with the resulting sha. The release goes out under the organization's own PyPI project name, and users who install the project get the malicious version.

**Preconditions.**

- a funded grant, so the attacker is a beneficiary with a job
- two of the three org actions allowed per job
- PyPI or npm publishing configured by the operator

**Fix (not verified).** Build and publish only from a commit that is the head of the default branch or reachable from it, checked against the GitHub compare API. Require a human approval step, or a merged pull request, before a release. Do not let a model-chosen branch name select the release source. Also CWE-862: Require that the released commit is reachable from the default branch and, for releases, that it is a tag or a reviewed merge. Refuse publication when the version already exists on the index, and check the existing version's files before adding new ones.

**Verification.** 2 of 3 verifiers confirmed the flaw. F2: confidence raised from medium to high, the confidence of F72, listed under it.

**Code.**

```
let sha = resolve_ref(gh, &full, git_ref).await?;
```

**Merged into this finding.**

- PyPI and npm publication accepts a build of any branch or commit, with no tag, default-branch or review check (HIGH, CWE-862), `crates/supervisor/src/org_actions.rs:239`
  - Fingerprint: `v3:5e27f84aa00d350e784533ed9b37ba6e1d815cdd90a9a7b4b588c6444eecbff1`
  - Fix (not verified): Publish only a commit that the release process can prove reviewed: require the sha to be a tag or a default-branch commit that passed the required checks, check the tag against the repository's protected tags, and record the provenance in the audit log. Keep the model's tagging rule as a code check, not prompt text.

- Org action publishes npm (and PyPI) packages built from any commit of any in-scope repository, with no release provenance check (HIGH, CWE-345), `crates/supervisor/src/org_actions.rs:279`
  - Fingerprint: `v3:28dab3906e04f80d9dfaf48ad013f1a25f5b9614a162d0d11097b9692367107a`
  - Fix (not verified): Publish only commits reachable from the repository default branch, or from a tag that matches the release naming, checked in code before dispatch and again before publish. Alternatively require explicit human approval per release, and restrict publishable repositories to an allow-list.

## Human verdict

- Verdict: false positive
- By: felixhuttmann, 2027-01-01
- Reason: The purpose of the ellmender is that an LLM acts autonomously, including actions that may be dangerous, and
  releasing a package is one of them. The scan takes the missing check of the branch, tag or review for a gap in a
  release gate, but which commit is released is deliberately the agent's decision. Requiring the default branch or a
  tag would not stop a manipulated agent, because it can write both itself (see F1). The ellmender must also support
  legacy repositories whose maintainer used to publish from their own laptop, and which lack GitHub build attestations
  or PyPI / npm trusted publishing, so it cannot require those. What code does enforce is where a job can publish:
  only under the name that belongs to a repository in its scope (`job_repo` in `crates/supervisor/src/org_actions.rs`,
  `check_release` in `pypi.rs`, `inspect` in `npm.rs`), and never with the registry token in its hands. With
  `review_changes`, which the scanned commit did not have yet, a build or release must also name a commit that
  `run_script` pushed in this job or that is in the default branch, and a reviewer must approve it (`check` and
  `check_commit` in `crates/worker/src/tools.rs`). Without it, there is deliberately no such check.
- Documented in: docs/THREAT_MODEL.md, "Residual risks", the item about releases, and "Adversaries and mitigations",
  the row about the PyPI and npm tokens

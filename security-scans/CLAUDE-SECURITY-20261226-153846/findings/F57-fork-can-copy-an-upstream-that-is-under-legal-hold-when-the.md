# F57 — Fork can copy an upstream that is under legal hold when the takedown left it public

- Severity: LOW
- Confidence: medium
- Category: Missing Authorization
- Fingerprint: `v3:5e832f159f9ba526dc15583d9434e6606f41c8d71922012d1f11e6e3248d8d48`

**Impact.** Legal position of the operator: content under a takedown is republished in a new repository.

**Where.** `crates/supervisor/src/org_actions.rs:58` in `execute` — CWE-862

**What.** Untrusted source: the upstream argument of a fork action, from the job. Dangerous sink: a fork that copies the upstream's contents into a new organization repository. The takedown index is checked only for the new name (line 54), so a taken-down upstream is refused only if its takedown made it private (line 47). With Archive or NotifyOperator, or when the automatic action failed, the repository stays public and can be copied under a new name that is not in the index, and the copy then enters job scope. This needs a non-default takedown configuration or a failed action, which lowers the rating.

**Exploit scenario.** A takedown is filed against a repository that is set to NotifyOperator. A beneficiary forks it into a new name that is not in the takedown index and publishes it from there.

**Preconditions.**

- Non-default takedown_action (Archive or NotifyOperator), or an automatic takedown that failed
- A job from a funded grant

**Fix (not verified).** Check the upstream against the takedown index as well as the target name, and refuse forks of any repository that is archived or under legal hold.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
let fork = gh.fork_into(upstream, &cfg.org).await?;
```

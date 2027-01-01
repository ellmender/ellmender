# F64 — Sandbox git clone runs outside the no-network namespace and honours a global git config that bash can rewrite, so an insteadOf rule redirects the clone to an internal address

- Severity: LOW
- Confidence: medium
- Category: Server-Side Request Forgery (SSRF)
- Fingerprint: `v3:f0328caa4cf8334d2548d0e8adbe512f24656de787e64c1f53755a12a6af6a56`

**Impact.** Server-side request forgery from the sandbox VM into the job's VPC, as in the finding above, and it also affects later git operations in the same job.

**Where.** `crates/worker/src/sandbox/server.rs:110` in `run` — CWE-918

**What.** Same root cause as the finding above, at a different sink and with a different config file. serve() writes \$work/.gitconfig at startup (server.rs:39), and command() sets HOME to the workspace (server.rs:123), so git reads that file as its global config. Bash with network=false can overwrite it (server.rs:145; file writes are unrestricted). A `url.<base>.insteadOf` entry then rewrites the `https://github.com/` clone URL to an internal address. The clone runs in the root netns through git() and git_bytes() (server.rs:160-167), so the namespace does not apply. The same rewrite also changes every later git call in the job, including the fetch in pack() (server.rs:183). Limits, as above: error text only, the same reach that network=true already gives, no credentials on the VM. Open point: I did not execute git, so I did not confirm that the rewrite takes effect here; the behaviour is the documented git behaviour for global config under HOME.

**Exploit scenario.** The agent runs a hostile script that appends `[url "http://169.254.169.254/"] insteadOf = https://github.com/` to \~/.gitconfig, then calls git_clone. The clone request is redirected to the internal address from the root netns, and the error text is returned to the agent.

**Preconditions.**

- A job whose agent runs attacker-controlled repository code and then calls git_clone or git_push

**Fix (not verified).** Set GIT_CONFIG_GLOBAL to a file outside the workspace that the sandbox cannot write, and GIT_CONFIG_NOSYSTEM=1, for every git call. Run git in the same netns policy as bash.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
self.git(&self.work, &["clone", "--no-recurse-submodules", &format!("{}/{repo}.git", self.git_base), name]).await?;
```

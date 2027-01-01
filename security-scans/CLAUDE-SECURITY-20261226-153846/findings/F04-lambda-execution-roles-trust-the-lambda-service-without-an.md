# F4 — Lambda execution roles trust the Lambda service without an aws:SourceAccount condition, so a function in another account could run with the http or tasks role

- Severity: HIGH
- Confidence: low
- Category: Externally Controlled Reference to a Resource in Another Sphere
- Fingerprint: `v3:a1521d0b8b36e3681592f5209eb4f46565dc14d90b70ee7d8094d4bbe49a5e43`

**Impact.** Full compromise of the supervisor's secrets, its state table (grants and job records), and the federation identity that funders trust. Severity is HIGH rather than CRITICAL only because the cross-account behaviour is unverified.

**Where.** `deploy/terraform/modules/supervisor-aws/main.tf:86` in `data.aws_iam_policy_document.lambda_assume` — CWE-441

**What.** Untrusted source: any AWS account holder, who controls the code of a Lambda function created in their own account. Dangerous sink: the trust statement at line 86 lets lambda.amazonaws.com assume the http and tasks execution roles (lines 109-117) with no aws:SourceAccount or aws:SourceArn condition, so a function in another account that names these role ARNs would run with their permissions. Those permissions are GetSecretValue on the supervisor secret (lines 97-101), DynamoDB item access on the state table (lines 91-96), and sts:AssumeRole into the federation role (lines 159-187). Not settled: whether Lambda accepts an execution role from a different account; the caller would need iam:PassRole, which an account owner can grant to themselves. I could not test this from the repository. Checked: the account ID is public through the /v1/policy route (crates/supervisor/src/main.rs lines 320 and 343, and crates/supervisor/src/federation.rs lines 66-67, which returns the federation role ARN), and the role names are predictable from the default name (variables.tf line 4, main.tf line 12).

**Exploit scenario.** An attacker with an AWS account creates a Lambda function in that account with execution role arn:aws:iam::&lt;operator account>:role/ellmender-http (the account ID is public via /v1/policy, and the name follows the default). If Lambda accepts the cross-account role, the attacker's code runs with the role's permissions: it reads the supervisor secret (GitHub App key, envelope key, any publish tokens), reads and writes the state table, and assumes the federation role to reach funders' clouds.

**Preconditions.**

- Lambda accepts an execution role from another account (not verifiable from the repository)
- The operator uses the default name prefix, or the role names are otherwise guessable
- The attacker holds any AWS account

**Fix (not verified).** Add a Condition to the Lambda trust with StringEquals aws:SourceAccount set to the operator account ID (data.aws_caller_identity). Consider ArnLike aws:SourceArn on the function ARNs, if that works for execution roles.

**Verification.** 2 of 2 verifiers confirmed the flaw.

**Code.**

```
identifiers = ["lambda.amazonaws.com"]
```

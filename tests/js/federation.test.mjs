// The setup that the funding page shows. Run: node --test tests/js/federation.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { awsPermissions, awsSetup, awsTrustPolicy, binding, gcpSetup, newFunderSecret } from "../../site/federation.js";

const secret = "ab".repeat(32);
const bound = `ellmender:v1:583231:${createHash("sha256").update(secret).digest("hex")}`;

test("the binding is the one the supervisor computes (binding_vector in federation.rs)", async () => {
  assert.equal(await binding(583231, secret), bound);
  assert.match(newFunderSecret(), /^[0-9a-f]{64}$/);
});

test("trust policies always require identity and binding", () => {
  const google = awsTrustPolicy({ google_subject: "42" }, bound).Statement[0];
  assert.deepEqual(google.Condition.StringEquals, { "accounts.google.com:sub": "42", "accounts.google.com:oaud": bound });
  const role = awsTrustPolicy({ role_arn: "arn:aws:iam::1:role/f" }, bound).Statement[0];
  assert.deepEqual([role.Principal.AWS, role.Condition.StringEquals], ["arn:aws:iam::1:role/f", { "sts:ExternalId": bound }]);
});

test("permissions follow what the grant pays for", () => {
  assert.equal(awsPermissions({ compute: true, bedrock: false }).Statement.length, 1);
  assert.ok(!JSON.stringify(awsPermissions({ compute: false, bedrock: true })).includes("ec2"));
  const vertexOnly = gcpSetup({ issuer: "https://i", subject: "42" }, bound, { compute: false, vertex: true });
  assert.ok(vertexOnly.includes("roles/aiplatform.user") && !vertexOnly.includes("compute.instanceAdmin"));
});

test("the commands are valid shell and pass the values unchanged", () => {
  const stub = 'aws() { printf "%s\\n" "$@"; }; gcloud() { if [ "$2" = describe ]; then echo 99; else printf "%s\\n" "$@"; fi; }\n';
  const run = (script) => execFileSync("bash", ["-euc", stub + script], { encoding: "utf8" });
  const aws = run(awsSetup({ google_subject: "42" }, bound, { compute: true, bedrock: true }));
  assert.ok(aws.includes(JSON.stringify(awsTrustPolicy({ google_subject: "42" }, bound), null, 2)));
  const gcp = run(gcpSetup({ issuer: "https://i", subject: "arn:aws:iam::1:role/f" }, bound, { compute: true, vertex: true }));
  assert.ok(gcp.includes(`\n${bound}\n`) && gcp.includes('\nassertion.sub == "arn:aws:iam::1:role/f"\n'));
  assert.ok(gcp.includes("principal://iam.googleapis.com/projects/99/locations/global/workloadIdentityPools/ellmender/subject/arn:aws:iam::1:role/f\n"));
});

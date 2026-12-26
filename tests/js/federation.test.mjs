// The setup that the funding page shows. Run: node --test tests/js/federation.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { awsPermissions, awsSetup, awsTerraform, awsTrustPolicy, binding, gcpSetup, gcpTerraform } from "../../site/federation.js";

const bound = binding(583231);

test("the binding is the one the supervisor computes (binding_vector in federation.rs)", () => {
  assert.equal(bound, "ellmender:v2:funder:583231");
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

// Whether Terraform accepts them is tested by scripts/terraform-setup-test.sh.
test("the Terraform code gives the same access as the commands", () => {
  const aws = awsTerraform({ google_subject: "42" }, bound, { compute: true, bedrock: true });
  for (const policy of [awsTrustPolicy({ google_subject: "42" }, bound), awsPermissions({ compute: true, bedrock: true })]) {
    assert.ok(aws.includes(`jsonencode(${JSON.stringify(policy, null, 2)})`));
  }
  const needs = { compute: true, vertex: true };
  const [shell, terraform] = [gcpSetup, gcpTerraform].map((f) => f({ issuer: "https://i", subject: "42" }, bound, needs));
  const names = (text) => [...new Set(text.match(/roles\/[A-Za-z0-9.]+|[a-z]+\.googleapis\.com(?=[" \n])/g))].sort();
  assert.deepEqual(names(terraform), names(shell));
  assert.ok(terraform.includes(`allowed_audiences = ["${bound}"]`) && terraform.includes('"assertion.sub == \\"42\\""'));
});

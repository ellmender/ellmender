// The setup that the funding page shows. Run: node --test tests/js/federation.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { awsPermissions, awsSetup, awsTerraform, awsTrustPolicy, binding, gcpSetup, gcpTerraform } from "../../site/federation.js";

const funder = { id: 583231, login: "octocat" };
const bound = binding(funder.id);
const awsGoogle = { google_subject: "42", google_email: "e@p.iam.gserviceaccount.com" };
const gcpTrusts = [
  { issuer: "https://i", claim: "email", identity: "e@p.iam.gserviceaccount.com" },
  { issuer: "https://i", claim: "sub", identity: "arn:aws:iam::1:role/f" },
];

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
  assert.ok(!JSON.stringify(awsPermissions({ compute: true, bedrock: false })).includes("bedrock"));
  assert.ok(!JSON.stringify(awsPermissions({ compute: false, bedrock: true })).match(/ec2|iam/));
  const vertexOnly = gcpSetup(gcpTrusts[0], funder, { compute: false, vertex: true });
  assert.ok(vertexOnly.includes("roles/aiplatform.user") && !vertexOnly.includes("compute.instanceAdmin"));
});

test("the commands are valid shell and pass the values", () => {
  const stub = 'aws() { printf "%s\\n" "$@"; }; gcloud() { if [ "$2" = describe ]; then echo 99; else printf "%s\\n" "$@"; fi; }\n';
  const run = (script) => execFileSync("bash", ["-euc", stub + script], { encoding: "utf8" });
  for (const trust of [awsGoogle, { role_arn: "arn:aws:iam::1:role/f" }]) {
    const aws = run(awsSetup(trust, funder, { compute: true, bedrock: true }));
    assert.ok(aws.includes(JSON.stringify(awsTrustPolicy(trust, bound), null, 2)));
    assert.ok(aws.includes(JSON.stringify(awsPermissions({ compute: true, bedrock: true }), null, 2)));
  }
  for (const trust of gcpTrusts) {
    const gcp = run(gcpSetup(trust, funder, { compute: true, vertex: true }));
    assert.ok(gcp.includes(`\n${bound}\n`) && gcp.includes(`\nassertion.${trust.claim} == '${trust.identity}'\n`));
    assert.ok(gcp.includes(`principal://iam.googleapis.com/projects/99/locations/global/workloadIdentityPools/ellmender/subject/${trust.identity}\n`));
  }
});

// Whether Terraform accepts them, and what values result, is tested by scripts/terraform-setup-test.sh.
test("the Terraform code gives the same access as the commands", () => {
  const aws = awsTerraform(awsGoogle, funder, { compute: true, bedrock: true });
  assert.ok(aws.includes(`jsonencode(${JSON.stringify(awsPermissions({ compute: true, bedrock: true }), null, 2)})`));
  const needs = { compute: true, vertex: true };
  const [shell, terraform] = [gcpSetup, gcpTerraform].map((f) => f(gcpTrusts[0], funder, needs));
  const names = (text) => [...new Set(text.match(/roles\/[A-Za-z0-9.]+|[a-z]+\.googleapis\.com(?=[" \n])/g))].sort();
  assert.deepEqual(names(terraform), names(shell));
});

test("each opaque id is written once, next to what it means", () => {
  const all = { compute: true, bedrock: true, vertex: true };
  const link = "@octocat: https://api.github.com/user/583231";
  for (const code of [awsSetup(awsGoogle, funder, all), awsTerraform(awsGoogle, funder, all), gcpSetup(gcpTrusts[0], funder, all), gcpTerraform(gcpTrusts[0], funder, all)]) {
    assert.ok(code.includes(link));
    assert.equal(code.replace(link, "").match(/583231/g).length, 1);
  }
  for (const write of [awsSetup, awsTerraform]) assert.equal(write(awsGoogle, funder, all).match(/\b42\b/g).length, 1);
});

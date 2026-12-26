// The funding form. Run: node --test tests/js/form.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import { parseBeneficiaries } from "../../site/beneficiaries.js";

test("beneficiaries are separated by commas, semicolons or white space", () => {
  assert.deepEqual(parseBeneficiaries(" @alice,bob; carol\n dave\te-ve ,"), ["alice", "bob", "carol", "dave", "e-ve"]);
  assert.deepEqual(parseBeneficiaries("Alice alice @ALICE"), ["Alice"]);
});

test("mistakes are reported", () => {
  assert.throws(() => parseBeneficiaries(" , "), /at least one/);
  assert.throws(() => parseBeneficiaries("a b c d e f"), /at most 5/);
  assert.throws(() => parseBeneficiaries("alice not/a/login"), /"not\/a\/login"/);
});

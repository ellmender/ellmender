// The funding form. Run: node --test tests/js/form.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DEFAULT_GCP_REGION, gcpRegions, gcpZone } from "../../site/regions.js";
import { parseBeneficiaries } from "../../site/beneficiaries.js";
import { threadUrl } from "../../site/links.js";

test("beneficiaries are separated by commas, semicolons or white space", () => {
  assert.deepEqual(parseBeneficiaries(" @alice,bob; carol\n dave\te-ve ,"), ["alice", "bob", "carol", "dave", "e-ve"]);
  assert.deepEqual(parseBeneficiaries("Alice alice @ALICE"), ["Alice"]);
});

test("mistakes are reported", () => {
  assert.throws(() => parseBeneficiaries(" , "), /at least one/);
  assert.throws(() => parseBeneficiaries("a b c d e f"), /at most 5/);
  assert.throws(() => parseBeneficiaries("alice not/a/login"), /"not\/a\/login"/);
});

test("Google Cloud regions become zones that exist", () => {
  const prices = JSON.parse(readFileSync(new URL("../../crates/core/src/prices.json", import.meta.url), "utf8")).gcp;
  const regions = gcpRegions(prices);
  assert.ok(regions.includes(DEFAULT_GCP_REGION) && !regions.includes("us-west8"));
  assert.equal(gcpZone(DEFAULT_GCP_REGION), "us-central1-a");
  assert.equal(gcpZone("us-east1"), "us-east1-b");
  assert.equal(gcpZone("europe-west1"), "europe-west1-b");
});

test("only threads and comments on GitHub become links", () => {
  for (const url of [
    "https://github.com/ellmender/hello-world/issues/6#issuecomment-8290240837",
    "https://github.com/ellmender/a.b_c/pull/1/",
    "https://github.com/Ellmender/proposals/discussions/3#discussioncomment-4",
  ]) assert.equal(threadUrl(` ${url}\n`), url);
  for (const bad of [
    undefined, null, "", "javascript:alert(1)", "http://github.com/a/b/issues/1", "https://evil.example/a/b/issues/1",
    "https://github.com@evil.example/a/b/issues/1", "https://github.com.evil.example/a/b/issues/1",
    "https://github.com/a/../issues/1", "https://github.com/a/b/issues/1/../../x", "https://github.com/a/b/issues/1?x=y",
    "https://github.com/a/b/issues/1#x", "https://github.com/a/b/issues/1\njavascript:alert(1)", "https://github.com/a/b",
  ]) assert.equal(threadUrl(bad), null, String(bad));
});

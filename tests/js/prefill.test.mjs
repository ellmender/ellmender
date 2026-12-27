// Links that fill in the funding form. Run: node --test tests/js/prefill.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { prefill } from "../../site/prefill.js";

// As much of a form as prefill() uses.
function fakeForm() {
  const input = (name, value = "", ok = () => true) => ({ name, type: "text", value, checkValidity() { return ok(this.value); } });
  const radio = (name, value, more = {}) => ({ name, type: "radio", value, checked: false, closest: () => null, ...more });
  const elements = [
    input("beneficiaries"), input("days", "14", (v) => v >= 1 && v <= 90), input("aws_role_arn"),
    input("anthropic_api_key"), { name: "spot", type: "checkbox", checked: true }, { name: "consent", type: "checkbox", checked: false },
    radio("compute", "aws", { disabled: true }), radio("compute", "gcp"),
    radio("aws_access", "role", { closest: () => ({}) }),
  ];
  return {
    get: (name, value) => elements.find((e) => e.name === name && (value === undefined || e.value === value)),
    querySelectorAll: (selector) => elements.filter((e) => selector === `[name="${e.name}"]`),
  };
}
const run = (query) => {
  const form = fakeForm();
  return { form, ...prefill(form, new URLSearchParams(query)) };
};

test("fields are filled in and reported", () => {
  const { form, filled, ignored } = run("beneficiaries=alice,@bob&days=7&spot=false&compute=gcp&aws_role_arn=arn:x");
  assert.deepEqual(filled, [["Beneficiaries", "alice, bob"], ["Valid for (days)", "7"], ["Spot VMs", "false"], ["Worker VMs", "gcp"], ["AWS role", "arn:x"]]);
  assert.deepEqual(ignored, []);
  assert.equal(form.get("days").value, "7");
  assert.equal(form.get("spot").checked, false);
  assert.equal(form.get("compute", "gcp").checked, true);
});

test("the ellmender's own links work", () => {
  assert.equal(run("?beneficiary=alice").form.get("beneficiaries").value, "alice");
});

test("credentials and the consent are never taken from a link", () => {
  const { form, filled, ignored } = run("anthropic_api_key=sk&consent=true&consent_responsibility=true&constructor=x");
  assert.deepEqual([filled, ignored], [[], ["anthropic_api_key", "consent", "consent_responsibility", "constructor"]]);
  assert.equal(form.get("anthropic_api_key").value, "");
  assert.equal(form.get("consent").checked, false);
});

test("what the form does not accept or offer leaves it unchanged", () => {
  const { form, filled, ignored } = run("days=900&beneficiaries=no/login&compute=aws&aws_access=role&spot=maybe");
  assert.deepEqual([filled, ignored], [[], ["days", "beneficiaries", "compute", "aws_access", "spot"]]);
  assert.equal(form.get("days").value, "14");
});

test("other visits are left alone", () => {
  const { filled, ignored } = run("watch=abc&job=1&grant=abc&days=");
  assert.deepEqual([filled, ignored], [[], []]);
});

test("the supervisor serves every script of the page", () => {
  const read = (path) => readFileSync(new URL("../../" + path, import.meta.url), "utf8");
  const main = read("crates/supervisor/src/main.rs");
  for (const [, file] of read("site/app.js").matchAll(/from "\.\/(.+?)"/g)) assert.ok(main.includes(`"/fund/${file}"`), file);
});

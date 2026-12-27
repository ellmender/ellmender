// Fills in the funding form from the page's address, e.g. ?llm=openai-chatgpt&compute=aws&days=7.
// Whoever made the link chose the values, so app.js shows them and warns.
// Touches the DOM only through the form it is given: tests/js/prefill.test.mjs runs it in Node.
import { parseBeneficiaries } from "./beneficiaries.js";

// The parameters, named like the form's fields. Deliberately not here: credentials, which don't belong
// in an address (it ends up in logs and the browser history), and the consent.
const FIELDS = {
  beneficiaries: "Beneficiaries",
  starting_point: "Starting point",
  max_llm_usd: "Max LLM spend (USD)",
  max_compute_usd: "Max compute spend (USD)",
  days: "Valid for (days)",
  spot: "Spot VMs",
  llm: "AI model provider",
  compute: "Worker VMs",
  aws_region: "AWS region",
  aws_access: "AWS access",
  aws_role_arn: "AWS role",
  gcp_region: "Google Cloud region",
  gcp_access: "Google Cloud access",
  gcp_provider: "Workload identity pool provider",
  gcp_service_account: "Google Cloud service account",
};
// In the links that the ellmender posts.
const ALIASES = { beneficiary: "beneficiaries" };
// For other purposes than the form (see app.js).
const OTHER = ["watch", "job", "grant"];

// Returns what was filled in, as [label, value], and the names of the parameters that were not used.
// Call it once the form offers all its choices.
export function prefill(form, params) {
  const filled = [];
  const ignored = [];
  for (const [param, raw] of params) {
    const name = Object.hasOwn(ALIASES, param) ? ALIASES[param] : param;
    const value = raw.trim();
    if (OTHER.includes(name) || !value) continue;
    const shown = Object.hasOwn(FIELDS, name) ? fill([...form.querySelectorAll(`[name="${name}"]`)], name, value) : null;
    if (shown === null) ignored.push(param);
    else filled.push([FIELDS[name], shown]);
  }
  return { filled, ignored };
}

// The value as the form now has it, or null if the form does not accept it.
function fill(elements, name, value) {
  const [el] = elements;
  if (!el) return null;
  if (el.type === "radio") {
    const choice = elements.find((e) => e.value === value && !e.disabled && !e.closest("[data-trust][hidden]"));
    if (!choice) return null;
    choice.checked = true;
    return value;
  }
  if (el.type === "checkbox") {
    if (value !== "true" && value !== "false") return null;
    el.checked = value === "true";
    return value;
  }
  if (name === "beneficiaries") {
    try { value = parseBeneficiaries(value).join(", "); } catch { return null; }
  }
  const before = el.value;
  el.value = value;
  // Selects and number fields become empty if they cannot take the value.
  if (el.value && el.checkValidity()) return el.value;
  el.value = before;
  return null;
}

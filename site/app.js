import { sealEnvelope } from "./envelope.js";
import { parseBeneficiaries } from "./beneficiaries.js";
import { awsSetup, awsTerraform, gcpSetup, gcpTerraform } from "./federation.js";
import { DEFAULT_GCP_REGION, gcpRegions, gcpZone } from "./regions.js";
import { authorizeUrl, currentSession, endSession, saveSession, signInReturn } from "./signin.js";

// Must match AWS_STANDARD_REGIONS in crates/core/src/policy.rs.
const AWS_REGIONS = [
  "us-east-1", "us-east-2", "us-west-1", "us-west-2", "ca-central-1", "ca-west-1", "mx-central-1", "sa-east-1",
  "eu-central-1", "eu-central-2", "eu-west-1", "eu-west-2", "eu-west-3", "eu-south-1", "eu-south-2", "eu-north-1",
  "il-central-1", "me-south-1", "me-central-1", "af-south-1", "ap-east-1", "ap-east-2", "ap-south-1", "ap-south-2",
  "ap-northeast-1", "ap-northeast-2", "ap-northeast-3", "ap-southeast-1", "ap-southeast-2", "ap-southeast-3",
  "ap-southeast-4", "ap-southeast-5", "ap-southeast-6", "ap-southeast-7",
];

const form = document.getElementById("form");
const $ = (id) => document.getElementById(id);
const regionSelect = $("aws_region");
for (const r of AWS_REGIONS) regionSelect.add(new Option(r, r, r === "us-east-1", r === "us-east-1"));

const showError = (e) => ($("page-error").textContent = e.message || String(e));

// Coming back from GitHub: take the code out of the address, and restore what was there before.
const returned = signInReturn(location.search, sessionStorage);
if (returned) history.replaceState(null, "", location.pathname + returned.search);

// Prefill from the link the ellmender posts: ?beneficiary=…&starting_point=…
const params = new URLSearchParams(location.search);
form.elements.beneficiaries.value = params.get("beneficiary") ?? "";
form.elements.starting_point.value = params.get("starting_point") ?? "";

$("mac-hidden-files").hidden = !/^mac/i.test(navigator.userAgentData?.platform || navigator.platform);

const needsAws = () => form.elements.compute.value === "aws" || form.elements.llm.value === "bedrock";
const needsGcp = () => form.elements.compute.value === "gcp" || form.elements.llm.value === "vertex";
// Access through a trust relationship instead of a key.
const usesAwsRole = () => needsAws() && form.elements.aws_access.value === "role";
const usesGcpFederation = () => needsGcp() && form.elements.gcp_access.value === "federation";

let policy = null;

function refresh() {
  const llm = form.elements.llm.value;
  const compute = form.elements.compute.value;
  for (const el of document.querySelectorAll("[data-llm]")) el.hidden = el.dataset.llm !== llm;
  for (const [cloud, needed, model] of [["aws", needsAws(), llm === "bedrock"], ["gcp", needsGcp(), llm === "vertex"]]) {
    const block = document.querySelector(`[data-cloud="${cloud}"]`);
    block.hidden = !needed;
    block.querySelector(".used-for").textContent = [model && "the model", compute === cloud && "the worker VMs"].filter(Boolean).join(" and ");
  }
  $("aws-role").hidden = !usesAwsRole();
  $("aws-key").hidden = usesAwsRole();
  $("gcp-federation").hidden = !usesGcpFederation();
  $("gcp-key").hidden = usesGcpFederation();
  showPrice();
  showSetup("aws");
  showSetup("gcp");
}

// How long the compute budget lasts, by what the supervisor counts for the VMs of one job.
function showPrice() {
  if (!policy) return;
  const cloud = form.elements.compute.value;
  const place = cloud === "aws" ? form.elements.aws_region.value : form.elements.gcp_region.value;
  const price = policy.compute_usd_per_hour[cloud][place];
  const hours = Number(form.elements.max_compute_usd.value) / price;
  $("compute-price").textContent = price
    ? `The VMs of one job cost $${price.toFixed(2)} per hour in ${place}, so this lasts for about ${hours < 10 ? hours.toFixed(1) : Math.round(hours)} hours.`
    : `The VMs are not available in ${place || "this region"}.`;
}

// The commands for the choices made, for the signed-in funder.
function showSetup(cloud) {
  const session = currentSession(sessionStorage);
  const trust = policy?.federation?.[cloud];
  if (!session || !trust) return;
  const llm = form.elements.llm.value;
  const box = document.querySelector(`[data-setup="${cloud}"]`);
  const terraform = box.querySelector('[aria-selected="true"]').dataset.tab === "terraform";
  const needs = { compute: form.elements.compute.value === cloud, bedrock: llm === "bedrock", vertex: llm === "vertex" };
  const write = { aws: terraform ? awsTerraform : awsSetup, gcp: terraform ? gcpTerraform : gcpSetup }[cloud];
  box.querySelector("code").textContent = write(trust, session, needs);
  box.querySelector(".funder").textContent = "@" + session.login;
}
for (const box of document.querySelectorAll("[data-setup]")) {
  const tabs = [...box.querySelectorAll('[role="tab"]')];
  const select = (tab) => {
    for (const t of tabs) {
      t.setAttribute("aria-selected", String(t === tab));
      t.tabIndex = t === tab ? 0 : -1;
    }
    box.querySelector("pre").setAttribute("aria-labelledby", tab.id);
    showSetup(box.dataset.setup);
  };
  for (const tab of tabs) {
    tab.addEventListener("click", () => select(tab));
    tab.addEventListener("keydown", (ev) => {
      if (ev.key !== "ArrowLeft" && ev.key !== "ArrowRight") return;
      const other = tabs[(tabs.indexOf(tab) + 1) % tabs.length]; // there are two
      select(other);
      other.focus();
    });
  }
  const copy = box.querySelector(".copy");
  copy.addEventListener("click", async () => {
    await navigator.clipboard.writeText(box.querySelector("code").textContent);
    copy.textContent = "Copied";
    setTimeout(() => (copy.textContent = "Copy"), 2000);
  });
}
form.addEventListener("change", (ev) => (ev.target.name === "model" ? offerProviders() : refresh()));
form.elements.max_compute_usd.addEventListener("input", showPrice);
refresh();

const pubDoc = fetch("supervisor-key.json").then((r) => {
  if (!r.ok) throw new Error("could not load the supervisor public key");
  return r.json();
}).then((d) => {
  if (d.kid === "UNCONFIGURED") throw new Error("This funding page has not been configured with a supervisor key yet.");
  const u = new URL(d.endpoint);
  if (u.protocol !== "https:" && u.hostname !== "localhost") throw new Error("the supervisor endpoint must use https");
  d.endpoint = u.origin;
  return d;
});
pubDoc.then((d) => { $("kid").textContent = d.kid; $("endpoint").textContent = d.endpoint; })
  .catch(showError);

// Offer only the billing paths this supervisor accepts for its pinned model. (The supervisor
// enforces this anyway; this only saves funders a rejected submission.)
function offerProviders() {
  const m = policy && policy.models.find((x) => x.id === form.elements.model.value);
  const allowed = m ? m.providers : [];
  let keep = false;
  for (const el of document.querySelectorAll("[data-provider]")) {
    const ok = allowed.includes(el.dataset.provider);
    const input = el.querySelector("input");
    el.hidden = !ok;
    input.disabled = !ok;
    if (!ok) input.checked = false;
    keep ||= ok && input.checked;
  }
  if (!keep) {
    const first = document.querySelector("[data-provider]:not([hidden]) input");
    if (first) first.checked = true;
  }
  refresh();
}
pubDoc.then(() => call("GET", "/v1/policy")).then((p) => {
  policy = p;
  const box = $("models");
  p.models.forEach((m, i) => {
    const label = document.createElement("label");
    const input = Object.assign(document.createElement("input"), { type: "radio", name: "model", value: m.id, checked: i === 0 });
    label.append(input, ` ${m.id.startsWith("claude") ? "Claude" : "OpenAI"} (${m.id})`);
    box.append(label);
  });
  for (const r of gcpRegions(p.compute_usd_per_hour.gcp)) {
    const preset = r === DEFAULT_GCP_REGION;
    form.elements.gcp_region.add(new Option(r, r, preset, preset));
  }
  // Offer (and prefer) access without keys where the supervisor has an identity for it.
  for (const [cloud, value] of [["aws", "role"], ["gcp", "federation"]]) {
    if (!p.federation?.[cloud]) continue;
    document.querySelector(`[data-trust="${cloud}"]`).hidden = false;
    form.elements[`${cloud}_access`].value = value;
  }
  offerProviders();
  return startSession();
}).catch(showError);

// ---- who is signed in, and their grants

async function startSession() {
  if (!policy.sign_in) throw new Error("This supervisor does not accept grants yet: its operator has not set up signing in with GitHub.");
  if (returned?.body) {
    try {
      saveSession(await call("POST", "/v1/session", { body: returned.body }), sessionStorage);
    } catch (e) {
      showError(e);
    }
  } else if (returned) {
    showError(new Error(returned.error));
  }
  const session = currentSession(sessionStorage);
  $("signed-out").hidden = Boolean(session);
  $("signed-in").hidden = form.hidden = !session;
  if (!session) return;
  $("who").textContent = "@" + session.login;
  form.elements.beneficiaries.value ||= session.login;
  refresh();
  await showGrants();
}

$("sign-in").addEventListener("click", async () => {
  try {
    location.assign(await authorizeUrl(policy.sign_in, location.search, sessionStorage));
  } catch (e) {
    showError(e);
  }
});
$("sign-out").addEventListener("click", () => {
  endSession(sessionStorage);
  location.reload();
});

// A request on behalf of whoever is signed in.
async function callSignedIn(method, path, options) {
  const session = currentSession(sessionStorage);
  if (!session) throw new Error("Your sign-in has expired. Reload the page to sign in again (this clears the form).");
  return call(method, path, { ...options, token: session.token });
}

const people = (logins) => logins.map((l) => "@" + l).join(", ");

async function showGrants() {
  const grants = await callSignedIn("GET", "/v1/grants");
  $("no-grants").hidden = grants.length > 0;
  $("grants").replaceChildren(...grants.map((g) => {
    const about = document.createElement("span");
    const record = Object.assign(document.createElement("a"), { href: g.audit_url, target: "_blank", rel: "noopener", textContent: g.grant_id.slice(0, 12) });
    about.append(`For ${people(g.beneficiaries)}, up to $${g.budget.max_llm_usd} for the model and ${g.budget.max_compute_usd ? `$${g.budget.max_compute_usd} for compute` : `${g.budget.max_compute_hours} compute hours`}, until ${new Date(g.expires_at * 1000).toUTCString()} (`, record, ")");
    const revoke = Object.assign(document.createElement("button"), { type: "button", className: "secondary", textContent: "Revoke" });
    revoke.addEventListener("click", async () => {
      if (!confirm(`Revoke the grant for ${people(g.beneficiaries)}? Running jobs it pays for are stopped.`)) return;
      revoke.disabled = true;
      try {
        await callSignedIn("DELETE", `/v1/grants/${encodeURIComponent(g.grant_id)}`);
        $("revoke-status").textContent = `Grant ${g.grant_id} revoked. Running jobs it paid for are being stopped.`;
        await showGrants();
      } catch (e) {
        $("revoke-status").textContent = e.message || String(e);
        revoke.disabled = false;
      }
    });
    const item = document.createElement("li");
    item.append(about, revoke);
    return item;
  }));
}

// The viewer is on another origin, so that the transcripts it shows are not on the origin where
// credentials are entered. When it asks for the token of a grant (?watch=…&job=…), hand it over in the
// fragment, which no server sees, and only to the viewer that the supervisor names.
const liveKey = (grant) => `ellmender-live-${grant}`;
if (params.get("watch")) {
  const token = localStorage.getItem(liveKey(params.get("watch")));
  if (!token) {
    showError(new Error("This browser has no live access to that grant: it was submitted in another browser, or without a Google Cloud account in which a bucket could be created."));
  } else {
    pubDoc.then(() => call("GET", "/v1/policy")).then((p) => {
      if (!p.viewer_url) throw new Error("this supervisor has no viewer");
      const to = new URL(p.viewer_url);
      to.searchParams.set("job", params.get("job") ?? "");
      to.hash = `live=${params.get("watch")}.${token}`;
      location.replace(to);
    }).catch(showError);
  }
}

async function call(method, path, { body, token } = {}) {
  const { endpoint } = await pubDoc;
  const headers = {};
  if (body) headers["content-type"] = "application/json";
  if (token) headers.authorization = `Bearer ${token}`;
  let r;
  try {
    r = await fetch(endpoint + path, { method, headers, body: body && JSON.stringify(body), credentials: "omit" });
  } catch {
    throw new Error(`could not reach the supervisor at ${endpoint}`);
  }
  const text = await r.text();
  if (!r.ok) throw new Error(text || `${r.status} ${r.statusText}`);
  return JSON.parse(text);
}

// The access token's expiry (UNIX seconds) of a Codex login. The supervisor checks it again.
function codexLoginExpiry(auth) {
  const jwt = auth?.tokens?.access_token;
  if (auth?.auth_mode !== "chatgpt" || typeof jwt !== "string") throw new Error("the file is not a ChatGPT login from Codex CLI");
  const payload = JSON.parse(atob(jwt.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
  if (!Number.isInteger(payload.exp)) throw new Error("the Codex login has no expiry");
  return payload.exp;
}

async function readCodexLogin(f) {
  const file = f.elements.codex_auth.files[0];
  if (!file) throw new Error("choose your Codex auth.json");
  if (file.size > 32 * 1024) throw new Error("auth.json is unexpectedly large");
  let auth;
  try { auth = JSON.parse(await file.text()); } catch { throw new Error("auth.json is not valid JSON"); }
  codexLoginExpiry(auth);
  return auth;
}

function buildSecret(f, codexAuth) {
  const v = (n) => f.elements[n].value.trim();
  const llm = f.elements.llm.value;
  const compute = f.elements.compute.value;
  const secret = { llm, model: f.elements.model.value, compute, consent_publish_identity: f.elements.consent.checked };
  if (usesAwsRole()) {
    if (!v("aws_role_arn")) throw new Error("the ARN of the AWS role is required");
    secret.aws_role = { role_arn: v("aws_role_arn"), region: v("aws_region") };
  } else if (needsAws()) {
    if (!v("aws_access_key_id") || !v("aws_secret_access_key")) throw new Error("AWS credentials are required");
    secret.aws = { access_key_id: v("aws_access_key_id"), secret_access_key: v("aws_secret_access_key"), region: v("aws_region") };
    if (v("aws_session_token")) secret.aws.session_token = v("aws_session_token");
  }
  if (usesGcpFederation()) {
    if (!v("gcp_provider") || !v("gcp_service_account")) throw new Error("the workload identity pool provider and the service account are required");
    secret.gcp = { federation: { provider: v("gcp_provider"), service_account: v("gcp_service_account") }, zone: gcpZone(v("gcp_region")) };
  } else if (needsGcp()) {
    let sa;
    try { sa = JSON.parse(v("gcp_sa")); } catch { throw new Error("the service account key is not valid JSON"); }
    if (sa.type !== "service_account") throw new Error("the GCP key must be a service account key");
    if (sa.token_uri && sa.token_uri !== "https://oauth2.googleapis.com/token") throw new Error("unexpected token_uri in the key file");
    secret.gcp = { service_account: sa, zone: gcpZone(v("gcp_region")) };
  }
  if (llm === "anthropic") {
    if (!v("anthropic_api_key")) throw new Error("an Anthropic API key is required");
    secret.anthropic_api_key = v("anthropic_api_key");
  }
  if (llm === "openai") {
    if (!v("openai_api_key")) throw new Error("an OpenAI API key is required");
    secret.openai_api_key = v("openai_api_key");
  }
  if (llm === "chatgpt") secret.codex_auth = codexAuth;
  return secret;
}

form.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("error").textContent = "";
  $("submit").disabled = true;
  try {
    const f = form;
    const now = Math.floor(Date.now() / 1000);
    const codexAuth = f.elements.llm.value === "chatgpt" ? await readCodexLogin(f) : undefined;
    let expiresAt = now + Number(f.elements.days.value) * 86400;
    if (codexAuth) {
      // Jobs must end before the login's access token expires (see crates/core/src/chatgpt.rs).
      const usableUntil = codexLoginExpiry(codexAuth) - (policy?.max_job_minutes ?? 180) * 60;
      if (usableUntil <= now + 3600) throw new Error("this Codex login expires too soon: run any Codex command to refresh it, then choose auth.json again");
      expiresAt = Math.min(expiresAt, usableUntil);
    }
    const grant = {
      beneficiaries: parseBeneficiaries(f.elements.beneficiaries.value),
      starting_point: f.elements.starting_point.value.trim() || undefined,
      expires_at: expiresAt,
      budget: { max_llm_usd: Number(f.elements.max_llm_usd.value), max_compute_usd: Number(f.elements.max_compute_usd.value) },
      spot: f.elements.spot.checked,
    };
    const secret = buildSecret(f, codexAuth);
    const { envelope } = await sealEnvelope(await pubDoc, grant, secret);
    const res = await callSignedIn("POST", "/v1/grants", { body: { envelope } });
    // Forget the plaintext credentials as far as a page can.
    for (const el of f.querySelectorAll('input[type="password"], input[type="file"], textarea')) el.value = "";
    $("r-grant").textContent = res.grant_id;
    $("r-beneficiaries").textContent = $("r-who").textContent = people(res.beneficiaries);
    $("r-expiry").textContent = new Date(res.expires_at * 1000).toUTCString();
    const id = res.funding_identity;
    $("r-identity").textContent = `${id.compute.provider} ${id.compute.account_id}; model via ${id.llm.provider} ${id.llm.account_id}`;
    $("r-audit").href = res.audit_url;
    $("r-audit").textContent = res.audit_url;
    $("r-start").textContent = res.started_on || "nothing yet: waiting for a mention";
    if (res.live_token) localStorage.setItem(liveKey(res.grant_id), res.live_token);
    $("r-live").textContent = res.live_token
      ? "Yes, in this browser: open a job in the viewer (linked in the ellmender's reply) and choose “Watch it live”."
      : "Not available: no bucket could be created in a Google Cloud project of yours. The grant works all the same.";
    $("result").hidden = false;
    $("result").scrollIntoView({ behavior: "smooth" });
    await showGrants().catch(showError);
  } catch (e) {
    $("error").textContent = e.message || String(e);
  } finally {
    $("submit").disabled = false;
  }
});

$("revoke").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  $("revoke-token-status").textContent = "";
  try {
    const id = f.elements.grant_id.value.trim();
    await call("DELETE", `/v1/grants/${encodeURIComponent(id)}`, { token: f.elements.token.value.trim() });
    f.elements.token.value = "";
    $("revoke-token-status").textContent = `Grant ${id} revoked. Running jobs it paid for are being stopped.`;
  } catch (e) {
    $("revoke-token-status").textContent = e.message || String(e);
  }
});

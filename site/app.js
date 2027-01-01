import { sealEnvelope } from "./envelope.js";
import { parseBeneficiaries } from "./beneficiaries.js";
import { awsSetup, awsTerraform, gcpSetup, gcpTerraform } from "./federation.js";
import { threadUrl } from "./links.js";
import { prefill } from "./prefill.js";
import { DEFAULT_AWS_REGION, DEFAULT_GCP_REGION, gcpRegions, gcpZone } from "./regions.js";
import { authorizeUrl, currentSession, endSession, saveSession, signInReturn } from "./signin.js";

const form = document.getElementById("form");
const $ = (id) => document.getElementById(id);

// "2026-12-26 15:19", in UTC: sorts by time.
const utc = (seconds) => new Date(seconds * 1000).toISOString().slice(0, 16).replace("T", " ");

const showError = (e) => ($("page-error").textContent = e.message || String(e));

// Coming back from GitHub: take the code out of the address, and restore what was there before.
const returned = signInReturn(location.search, sessionStorage);
if (returned) history.replaceState(null, "", location.pathname + returned.search);

const params = new URLSearchParams(location.search);

$("mac-hidden-files").hidden = !/^mac/i.test(navigator.userAgentData?.platform || navigator.platform);

const needsAws = () => form.elements.compute.value === "aws" || form.elements.llm.value.endsWith("-bedrock");
const needsGcp = () => form.elements.compute.value === "gcp" || form.elements.llm.value.endsWith("-vertex");
// Access through a trust relationship instead of a key.
const usesAwsRole = () => needsAws() && form.elements.aws_access.value === "role";
const usesGcpFederation = () => needsGcp() && form.elements.gcp_access.value === "federation";

let policy = null;

function refresh() {
  const llm = form.elements.llm.value;
  const compute = form.elements.compute.value;
  for (const el of document.querySelectorAll("[data-llm]")) el.hidden = el.dataset.llm !== llm;
  $("model").textContent = policy?.providers.find((p) => p.id === llm)?.model ?? "";
  for (const [cloud, needed, forModel] of [["aws", needsAws(), llm.endsWith("-bedrock")], ["gcp", needsGcp(), llm.endsWith("-vertex")]]) {
    const block = document.querySelector(`[data-cloud="${cloud}"]`);
    block.hidden = !needed;
    block.querySelector(".used-for").textContent = [forModel && "the model", compute === cloud && "the worker VMs"].filter(Boolean).join(" and ");
  }
  $("aws-role").hidden = !usesAwsRole();
  $("aws-key").hidden = usesAwsRole();
  $("gcp-federation").hidden = !usesGcpFederation();
  $("gcp-key").hidden = usesGcpFederation();
  for (const cloud of ["aws", "gcp"]) form.elements[`${cloud}_region`].closest("label").hidden = compute !== cloud;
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
  const session = currentSession(localStorage);
  const trust = policy?.federation?.[cloud];
  if (!session || !trust) return;
  const llm = form.elements.llm.value;
  const box = document.querySelector(`[data-setup="${cloud}"]`);
  const terraform = box.querySelector('[aria-selected="true"]').dataset.tab === "terraform";
  const needs = { compute: form.elements.compute.value === cloud, bedrock: llm.endsWith("-bedrock"), vertex: llm.endsWith("-vertex") };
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
form.addEventListener("change", refresh);
form.elements.max_compute_usd.addEventListener("input", showPrice);
refresh();

// { key, policy }, or null if the page is not served by the supervisor.
const boot = JSON.parse($("boot").textContent);

const pubDoc = (async () => {
  if (boot) return boot.key;
  const r = await fetch("supervisor-key.json");
  if (!r.ok) throw new Error("could not load the supervisor public key");
  return r.json();
})().then((d) => {
  if (d.kid === "UNCONFIGURED") throw new Error("This funding page has not been configured with a supervisor key yet.");
  const u = new URL(d.endpoint);
  if (u.protocol !== "https:" && u.hostname !== "localhost") throw new Error("the supervisor endpoint must use https");
  d.endpoint = u.origin;
  return d;
});

function offer(p) {
  policy = p;
  // Only the providers this supervisor accepts. (It checks grants anyway.)
  const accepted = p.providers.map((x) => x.id);
  for (const el of document.querySelectorAll("[data-provider]")) {
    if (!accepted.includes(el.dataset.provider)) el.remove();
  }
  const first = document.querySelector("[data-provider] input");
  if (first) first.checked = true;
  for (const r of gcpRegions(p.compute_usd_per_hour.gcp)) {
    const preset = r === DEFAULT_GCP_REGION;
    form.elements.gcp_region.add(new Option(r, r, preset, preset));
  }
  // The supervisor has prices only for the regions with a worker image.
  const awsRegions = Object.keys(p.compute_usd_per_hour.aws).sort();
  for (const r of awsRegions) {
    const preset = r === DEFAULT_AWS_REGION;
    form.elements.aws_region.add(new Option(r, r, preset, preset));
  }
  if (awsRegions.length === 0) {
    const aws = document.querySelector('input[name="compute"][value="aws"]');
    aws.disabled = true;
    aws.parentElement.append(": not available yet");
    form.elements.compute.value = "gcp";
  }
  // Offer (and prefer) access without keys where the supervisor has an identity for it.
  for (const [cloud, value] of [["aws", "role"], ["gcp", "federation"]]) {
    if (!p.federation?.[cloud]) continue;
    document.querySelector(`[data-trust="${cloud}"]`).hidden = false;
    form.elements[`${cloud}_access`].value = value;
  }
  refresh();
}

// ---- who is signed in, and their grants

async function startSession() {
  if (!policy.sign_in) throw new Error("This supervisor does not accept grants yet: its operator has not set up signing in with GitHub.");
  if (returned?.body) {
    try {
      saveSession(await call("POST", "/v1/session", { body: returned.body }), localStorage);
    } catch (e) {
      showError(e);
    }
  } else if (returned) {
    showError(new Error(returned.error));
  }
  const session = currentSession(localStorage);
  if (!session) return ($("signed-out").hidden = false);
  $("who").textContent = "@" + session.login;
  form.elements.beneficiaries.value ||= session.login;
  refresh();
  try {
    await showGrants();
  } catch (e) {
    if (e.status === 401) return ($("signed-out").hidden = false);
    showError(e);
  }
  $("signed-in").hidden = false;
}

$("sign-in").addEventListener("click", async () => {
  try {
    location.assign(await authorizeUrl(policy.sign_in, location.search, sessionStorage));
  } catch (e) {
    showError(e);
  }
});
$("sign-out").addEventListener("click", () => {
  endSession(localStorage);
  location.reload();
});

// A request on behalf of whoever is signed in.
async function callSignedIn(method, path, options) {
  const session = currentSession(localStorage);
  try {
    if (!session) throw Object.assign(new Error(), { status: 401 });
    return await call(method, path, { ...options, token: session.token });
  } catch (e) {
    if (e.status !== 401) throw e;
    endSession(localStorage);
    throw Object.assign(new Error("Your sign-in has expired. Reload the page to sign in again (this clears the form)."), { status: 401 });
  }
}

// While a request runs, which takes seconds if the supervisor has to start first.
function setBusy(button, busy) {
  button.disabled = busy;
  button.setAttribute("aria-busy", String(busy));
}

const people = (logins) => logins.map((l) => "@" + l).join(", ");

async function showGrants() {
  const grants = await callSignedIn("GET", "/v1/grants");
  $("no-grants").hidden = grants.length > 0;
  $("grants").hidden = grants.length === 0;
  $("grants").tBodies[0].replaceChildren(...grants.map((g) => {
    // Its jobs and spending in the viewer, which links to the record.
    let about = g.audit_url;
    if (policy.viewer_url) {
      about = new URL(policy.viewer_url);
      about.searchParams.set("grant", g.grant_id);
    }
    const record = Object.assign(document.createElement("a"), { href: about, target: "_blank", rel: "noopener", title: g.grant_id });
    record.append(Object.assign(document.createElement("code"), { textContent: g.grant_id.slice(0, 12) }));
    const revoke = Object.assign(document.createElement("button"), { type: "button", className: "secondary", textContent: "Revoke" });
    revoke.addEventListener("click", async () => {
      if (!confirm(`Revoke the grant for ${people(g.beneficiaries)}? Running jobs it pays for are stopped.`)) return;
      setBusy(revoke, true);
      try {
        await callSignedIn("DELETE", `/v1/grants/${encodeURIComponent(g.grant_id)}`);
        $("revoke-status").textContent = `Grant ${g.grant_id} revoked. Running jobs it paid for are being stopped.`;
        await showGrants();
      } catch (e) {
        $("revoke-status").textContent = e.message || String(e);
        setBusy(revoke, false);
      }
    });
    const compute = g.budget.max_compute_usd ? `$${g.budget.max_compute_usd}` : `${g.budget.max_compute_hours} h`;
    const row = document.createElement("tr");
    row.dataset.grant = g.grant_id;
    for (const content of [record, people(g.beneficiaries), `$${g.budget.max_llm_usd}`, compute, utc(g.created_at), utc(g.expires_at), revoke]) {
      row.insertCell().append(content);
    }
    row.cells[1].className = "people";
    return row;
  }));
}

// The public records of grants link here (?grant=…), so that the funder can revoke them.
function showLinkedGrant() {
  const id = params.get("grant");
  if (!id || $("signed-in").hidden) return;
  const row = [...$("grants").tBodies[0].rows].find((r) => r.dataset.grant === id);
  if (!row) {
    $("revoke-status").textContent = `Grant ${id} is not one of your active grants. It has expired or been revoked, or another GitHub user submitted it.`;
    return;
  }
  row.className = "linked";
  row.scrollIntoView({ block: "center" });
}

// The viewer is on another origin, so that the transcripts it shows are not on the origin where
// credentials are entered. When it asks for the token of a grant (?watch=…&job=…), hand it over in the
// fragment, which no server sees, and only to the viewer that the supervisor names.
const liveKey = (grant) => `ellmender-live-${grant}`;
async function handOver(grant) {
  const token = localStorage.getItem(liveKey(grant));
  if (!token) throw new Error("This browser has no live access to that grant: it was submitted in another browser, or without a Google Cloud account in which a bucket could be created.");
  if (!policy.viewer_url) throw new Error("this supervisor has no viewer");
  const to = new URL(policy.viewer_url);
  to.searchParams.set("job", params.get("job") ?? "");
  to.hash = `live=${grant}.${token}`;
  location.replace(to);
  await new Promise(() => {}); // Keep the page as it is until the viewer has loaded.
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
  if (!r.ok) throw Object.assign(new Error(text || `${r.status} ${r.statusText}`), { status: r.status });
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
  // Only for the VMs.
  const awsRegion = compute === "aws" ? v("aws_region") : DEFAULT_AWS_REGION;
  const secret = { llm, compute, consent_publish_identity: f.elements.consent.checked };
  if (usesAwsRole()) {
    if (!v("aws_role_arn")) throw new Error("the ARN of the AWS role is required");
    secret.aws_role = { role_arn: v("aws_role_arn"), region: awsRegion };
  } else if (needsAws()) {
    if (!v("aws_access_key_id") || !v("aws_secret_access_key")) throw new Error("AWS credentials are required");
    secret.aws = { access_key_id: v("aws_access_key_id"), secret_access_key: v("aws_secret_access_key"), region: awsRegion };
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
  if (llm === "anthropic-api") {
    if (!v("anthropic_api_key")) throw new Error("an Anthropic API key is required");
    secret.anthropic_api_key = v("anthropic_api_key");
  }
  if (llm === "openai-api") {
    if (!v("openai_api_key")) throw new Error("an OpenAI API key is required");
    secret.openai_api_key = v("openai_api_key");
  }
  if (llm === "openai-chatgpt") secret.codex_auth = codexAuth;
  return secret;
}

form.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("error").textContent = "";
  setBusy($("submit"), true);
  try {
    const f = form;
    const now = Math.floor(Date.now() / 1000);
    const codexAuth = f.elements.llm.value === "openai-chatgpt" ? await readCodexLogin(f) : undefined;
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
    $("r-choose").textContent = `grant=${res.grant_id.slice(0, 12)}`;
    $("r-beneficiaries").textContent = $("r-who").textContent = people(res.beneficiaries);
    $("r-expiry").textContent = `${utc(res.expires_at)} UTC`;
    const id = res.funding_identity;
    $("r-identity").textContent = `${id.compute.provider} ${id.compute.account_id}; model via ${id.llm.provider} ${id.llm.account_id}`;
    $("r-model").textContent = [res.model, res.model_note].filter(Boolean).join(". ");
    $("r-audit").href = res.audit_url;
    $("r-audit").textContent = res.audit_url;
    const startedOn = threadUrl(res.started_on);
    $("r-start").replaceChildren(startedOn
      ? Object.assign(document.createElement("a"), { href: startedOn, target: "_blank", rel: "noopener", textContent: startedOn })
      : res.started_on || "nothing yet: waiting for a mention");
    if (res.live_token) localStorage.setItem(liveKey(res.grant_id), res.live_token);
    $("r-live").textContent = res.live_token
      ? "Yes, in this browser: open a job in the viewer (linked in the ellmender's reply) and choose “Watch it live”."
      : "Not available: no bucket could be created in a Google Cloud project of yours. The grant works all the same.";
    await showGrants().catch(showError);
    $("result").hidden = false;
    $("result").scrollIntoView({ behavior: "smooth" });
  } catch (e) {
    $("error").textContent = e.message || String(e);
  } finally {
    setBusy($("submit"), false);
  }
});

// Whoever made the link chose what is in the form: say so before the funder relies on it.
let prefilled = { filled: [], ignored: [] };
function warnOfPrefill() {
  const { filled, ignored } = prefilled;
  if ($("signed-in").hidden || filled.length + ignored.length === 0) return;
  $("prefill-some").hidden = filled.length === 0;
  $("prefill-none").hidden = filled.length > 0;
  $("prefill-values").replaceChildren(...filled.flatMap(([label, value]) => [
    Object.assign(document.createElement("dt"), { textContent: label }),
    Object.assign(document.createElement("dd"), { textContent: value }),
  ]));
  $("prefill-ignored").hidden = ignored.length === 0;
  $("prefill-ignored-names").textContent = ignored.join(", ");
  $("prefill").showModal();
}
$("prefill-ok").addEventListener("click", () => $("prefill").close());
$("prefill-clear").addEventListener("click", () => location.replace(location.pathname));

async function start() {
  const key = await pubDoc;
  $("kid").textContent = key.kid;
  $("endpoint").textContent = key.endpoint;
  offer(boot ? boot.policy : await call("GET", "/v1/policy"));
  prefilled = prefill(form, params);
  refresh();
  if (params.get("watch")) await handOver(params.get("watch")).catch(showError);
  await startSession();
}
start().catch(showError).finally(() => {
  $("loading").hidden = true;
  $("page").hidden = false;
  showLinkedGrant();
  warnOfPrefill();
});

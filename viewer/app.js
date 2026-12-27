import { AUDIT, LiveBucket, TRANSCRIPTS, Parts, cleanDir, cleanGrant, describeDir, dirOfJob, fields, handedOver, jobsInLedger, jobsInTree, parseOutput, parseRecord, parseResult, rawUrl, repoUrl, resultText, revokeUrl, revokedAt, summarize, triggerUrl, watchUrl } from "./transcript.js";
import { code, el, link, markdown } from "./markdown.js";

const POLL_MS = 60_000; // GitHub caches files for five minutes, so more often is of no use
const LIVE_POLL_MS = 5_000; // as often as the worker uploads
const LIVE_DAYS = 7; // KEEP_DAYS in crates/core/src/live.rs
const $ = (id) => document.getElementById(id);
const main = $("main");

async function get(repo, path) {
  const r = await fetch(rawUrl(repo, path));
  if (r.status === 404) return null;
  if (!r.ok) throw new Error(`GitHub answered ${r.status} for ${path}`);
  return r.text();
}

const showError = (e) => ($("error").textContent = e ? `Could not load everything: ${e.message}` : "");
const github = (repo, path, kind = "blob") => `https://github.com/${repo}/${kind}/HEAD/${path}`;
const utc = (ms) => new Date(ms).toISOString().slice(0, 16).replace("T", " ") + " UTC";
const facts = (rows) => el("dl.facts", {}, rows.filter(([, v]) => v).flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]));

// ---- list of jobs

async function auditTree() {
  const r = await fetch(`https://api.github.com/repos/${AUDIT}/git/trees/HEAD?recursive=1`);
  if (r.status === 403 || r.status === 429) throw new Error("GitHub's hourly limit for anonymous requests is used up. Links to single jobs still work.");
  if (!r.ok) throw new Error(`GitHub answered ${r.status}`);
  return r.json();
}

async function showJobs() {
  $("status").textContent = "loading…";
  const { tree, truncated } = await auditTree();
  const jobs = jobsInTree(tree);
  $("status").textContent = `${jobs.length} jobs${truncated ? " (GitHub's list is incomplete)" : ""}`;
  const rows = jobs.map((j) => el("tr", {},
    el("td", {}, el("a", { href: `?job=${j.dir}` }, j.at ? utc(j.at) : j.dir)),
    el("td", {}, link(repoUrl(j.repo), j.repo ?? "–")),
    el("td", {}, link(triggerUrl(j), j.trigger?.replaceAll("-", " ") ?? j.dir.split("/").pop())),
    el("td", {}, link(j.who && `https://github.com/${j.who}`, j.who ?? "–")),
    el("td", {}, j.finished ? "finished" : el("span.badge.live", {}, "no result yet"))));
  const filter = el("input", { type: "search", placeholder: "Filter by repository, person, date…" });
  filter.setAttribute("aria-label", "Filter jobs");
  filter.addEventListener("input", () => {
    const words = filter.value.toLowerCase().split(/\s+/);
    for (const row of rows) row.hidden = !words.every((w) => row.textContent.toLowerCase().includes(w));
  });
  main.replaceChildren(
    el("h1", {}, "Jobs"),
    el("p.muted", {}, "Everything the ellmender was asked to do, and how it went about it. Read from the public ",
      link(`https://github.com/${AUDIT}`, "audit log"), " and ", link(`https://github.com/${TRANSCRIPTS}`, "transcripts"), "."),
    filter,
    el("div.scroll", {}, el("table.jobs", {},
      el("thead", {}, el("tr", {}, ["Started", "Repository", "Trigger", "Asked by", "Status"].map((h) => el("th", {}, h)))),
      el("tbody", {}, rows))));
}

// ---- one grant

async function showGrant(id) {
  $("status").textContent = "loading…";
  const [recordMd, ledgerJson] = await Promise.all([get(AUDIT, `grants/${id}.md`), get(AUDIT, `ledger/${id}.json`)]);
  if (recordMd === null) throw new Error(`there is no grant ${id}. A new one can take five minutes to appear.`);
  const record = parseRecord(recordMd);
  const ledger = ledgerJson && JSON.parse(ledgerJson);
  const revoked = revokedAt(recordMd);
  const active = revoked === null && record.expires_at > Date.now() / 1000;
  document.title = `Grant ${id.slice(0, 12)} – ellmender`;
  $("status").replaceChildren(el(active ? "span.badge.live" : "span.badge", {}, revoked !== null ? "revoked" : active ? "active" : "expired"));
  const usd = (n) => `$${(n ?? 0).toFixed(2)}`;
  const { llm, compute } = record.funding_identity ?? {};
  const budget = record.budget ?? {};
  const computeSpent = budget.max_compute_usd
    ? `${usd(ledger?.spent_compute_usd)} of ${usd(budget.max_compute_usd)}`
    : `${((ledger?.compute_seconds ?? 0) / 3600).toFixed(1)} of ${budget.max_compute_hours ?? 0} hours`;
  const people = record.beneficiaries ?? [record.beneficiary].filter(Boolean);
  const jobs = jobsInLedger(ledger);
  if (jobs.some((j) => !j.dir)) {
    // Without GitHub's list, they are shown without links.
    const all = await auditTree().then((t) => jobsInTree(t.tree), () => []);
    for (const j of jobs) j.dir ??= dirOfJob(j.id, people, all);
  }
  main.replaceChildren(
    el("section.job", {},
      el("h1", {}, "Grant ", el("code", {}, id.slice(0, 12))),
      facts([
        ["Pays for", people.flatMap((p, i) => [i ? ", " : "", link(`https://github.com/${p}`, `@${p}`)])],
        ["Accepted", record.accepted_at && utc(record.accepted_at * 1000)],
        [active ? "Expires" : "Expiry", record.expires_at && utc(record.expires_at * 1000)],
        ["Revoked", revoked],
        ["Spent on AI", `${usd(ledger?.spent_llm_usd)} of ${usd(budget.max_llm_usd)}`],
        ["Spent on compute", computeSpent],
        ["Paid from", [compute && `${compute.provider} ${compute.account_id}`, llm && `${llm.provider} ${llm.account_id}`].filter(Boolean).join(", ")],
        ["Starting point", record.starting_point && link(record.starting_point, record.starting_point)],
        ["Files", [link(github(AUDIT, `grants/${id}.md`), "grant record"), ledger ? [", ", link(github(AUDIT, `ledger/${id}.json`), "ledger")] : null]],
      ])),
    active ? el("p.muted", {}, "Are you the funder? ", link(revokeUrl(id), "Revoke this grant"), " on the funding page.") : "",
    el("h2", {}, "Jobs"),
    jobs.length ? el("ul", {}, jobs.map((j) => {
      if (!j.dir) return el("li", {}, el("code", {}, j.id));
      const d = describeDir(j.dir);
      return el("li", {}, el("a", { href: `?job=${j.dir}` }, d.at ? utc(d.at) : j.dir), d.repo ? ` ${d.repo}, ${d.trigger.replaceAll("-", " ")}, asked by @${d.who}` : null);
    })) : el("p.muted", {}, "It has not paid for any job yet."),
    el("p.muted", {}, "Spending is updated when a job ends."));
}

// ---- one job

function showRecord(dir, record) {
  const d = describeDir(dir);
  const repo = record.repo ?? d.repo;
  const kind = record.thread?.match(/\/(issues|pull|discussions)\/(\d+)/);
  const names = { issues: "issue", pull: "pull request", discussions: "discussion" };
  document.title = `${repo ?? dir}${kind ? ` #${kind[2]}` : ""} – ellmender job`;
  const llm = record.funding_identity?.llm;
  const compute = record.funding_identity?.compute;
  return el("section.job", {},
    el("h1", {}, repo ?? "Job", kind ? [" ", link(record.request ?? record.thread, `${names[kind[1]]} #${kind[2]}`)] : null),
    facts([
      ["Started", d.at && utc(d.at)],
      ["Asked by", record.beneficiary && link(`https://github.com/${record.beneficiary}`, `@${record.beneficiary}`)],
      ["Model", record.model && `${record.model} via ${record.llm_provider}`],
      ["Paid by", record.grant_record && [
        el("a", { href: `?grant=${record.grant_id}` }, `grant ${record.grant_id.slice(0, 12)}`),
        ` (${[compute && `${compute.provider} ${compute.account_id}`, llm && `${llm.provider} ${llm.account_id}`].filter(Boolean).join(", ")})`]],
      ["Attestation", record.attestation],
      ["Files", [link(github(AUDIT, dir, "tree"), "audit record"), ", ", link(github(TRANSCRIPTS, dir, "tree"), "transcript")]],
    ]));
}

function showResult(md) {
  const { facts: rows, summary } = parseResult(md);
  return [el("h2", {}, "Outcome"), markdown(summary || "No summary."), el("details.more", {}, el("summary", {}, "Usage and attestation"), facts(rows))];
}

/// The log: turns transcript entries into nodes, and connects tool results to their calls.
class Log {
  constructor(root) {
    this.root = root;
    this.clear();
  }

  clear() {
    this.root.replaceChildren();
    this.calls = new Map(); // ids are unique only within an attempt
    this.failed = [];
    this.attempt = 0;
    this.expanded ??= false;
  }

  add(part) {
    if (part.attempt !== this.attempt) {
      if (part.attempt > 1) this.root.append(el("p.divider", {}, `Continued on a new machine (attempt ${part.attempt})`));
      this.attempt = part.attempt;
    }
    this.opening = part.name.endsWith("0001");
    part.entries.forEach((entry, i) => {
      const blocks = typeof entry.content === "string" ? [{ type: "text", text: entry.content }] : entry.content ?? [];
      blocks.forEach((block, j) => {
        const node = this.block(entry.role, block, part.attempt);
        this.opening = false;
        if (!node) return;
        node.id = `${part.name}.${i + 1}${j ? `.${j + 1}` : ""}`;
        const anchor = el("a.anchor", { href: `#${node.id}`, title: "Link to this step" }, "#");
        node.prepend(anchor);
        this.root.append(node);
      });
    });
    if (!part.live) this.root.append(el("p.published", {}, link(github(part.repo, part.path), `published as ${part.name}`)));
  }

  block(role, b, attempt) {
    switch (b.type) {
      case "text":
        if (!b.text?.trim()) return null;
        if (role === "assistant") return el("article.said", {}, markdown(b.text));
        if (role === "system") return el("article.notice", {}, el("pre", {}, b.text));
        return this.given(b.text);
      case "thinking": case "reasoning_summary": {
        const text = b.thinking ?? b.text;
        return text?.trim() ? el("article.thought", {}, markdown(text)) : null;
      }
      case "tool_use": return this.call(b, attempt);
      case "tool_result": return this.result(b, attempt);
      case "redacted_thinking": case "openai_reasoning": return null; // encrypted
      default: return this.fold("block", b.type ?? "unknown", el("pre", {}, JSON.stringify(b, null, 2)));
    }
  }

  /// What the AI was given: the request, or a note from the worker. Not Markdown, but shown verbatim,
  /// because what is part of whose post matters here.
  given(text) {
    const node = el("article.given", {}, el("details", { open: this.opening && text.length < 4000 },
      el("summary", {}, el("b", {}, this.opening ? "Prompt" : "Note to the AI"), " ", el("span.what", {}, text.trim().split("\n")[0].replace(/^#+ /, ""))),
      el("pre.wrap", {}, text)));
    return node;
  }

  fold(name, what, ...body) {
    return el("article.tool", {}, el("details", { open: this.expanded },
      el("summary", {}, el("b", {}, name), " ", el("code.what", {}, what), el("span.outcome")),
      el("div.body", {}, body)));
  }

  call(b, attempt) {
    const input = fields(b.input ?? {}).map(([key, value]) => {
      const text = typeof value === "string" ? value : JSON.stringify(value);
      if (/^(summary|rationale|body\.body)$/.test(key)) return el("div.field", {}, el("span.label", {}, key), markdown(text));
      if (key === "command" || key === "content" || text.includes("\n") || text.length > 100) return el("div.field", {}, el("span.label", {}, key), el(key === "command" ? "div.wrapped" : "div", {}, code(text)));
      return el("div.field.short", {}, el("span.label", {}, key), el("code", {}, text));
    });
    const node = this.fold(b.name, summarize(b.name, b.input), input);
    node.classList.add("pending");
    this.calls.set(`${attempt}:${b.id}`, { node, name: b.name });
    return node;
  }

  result(b, attempt) {
    const text = resultText(b.content);
    const key = `${attempt}:${b.tool_use_id}`;
    const call = this.calls.get(key);
    // Without its call (which should not happen), show it on its own.
    const node = call?.node ?? this.fold("result", b.tool_use_id ?? "");
    this.calls.delete(key);
    const { status, failed, streams } = parseOutput(call?.name, text, b.is_error);
    node.classList.remove("pending");
    if (failed) {
      node.classList.add("failed");
      node.querySelector(".outcome").textContent = status === null ? "failed" : `exit ${status}`;
      this.failed.push(node);
    }
    const body = node.querySelector(".body");
    if (!streams.some(([, s]) => s.trim())) body.append(el("p.muted", {}, "No output."));
    for (const [label, s] of streams) if (s.trim()) body.append(el("div.field", {}, el("span.label", {}, label || "result"), code(s)));
    return call ? null : node;
  }

  /// Calls that never got a result, once the job is over.
  close() {
    for (const { node } of this.calls.values()) {
      node.classList.remove("pending");
      node.querySelector(".outcome").textContent = "no result recorded";
    }
    this.calls.clear();
  }

  toggle() {
    this.expanded = !this.expanded;
    for (const d of this.root.querySelectorAll(".tool > details")) d.open = this.expanded;
    return this.expanded;
  }
}

function reveal(node) {
  const details = node.querySelector("details");
  if (details) details.open = true;
  node.scrollIntoView({ block: "start" });
}

function revealLinked() {
  const node = document.getElementById(decodeURIComponent(location.hash.slice(1)));
  if (node?.closest("#log")) reveal(node);
}

// ---- live transcripts, for the funder

const liveKey = (grant) => `ellmender-live-${grant}`;

/// Take the token out of the address, where the funding page put it.
function keepHandedOver() {
  const live = handedOver(location.hash);
  if (!live) return;
  localStorage.setItem(liveKey(live.grant), live.token);
  history.replaceState(null, "", location.pathname + location.search);
}

function liveBucket(grant) {
  const token = grant && localStorage.getItem(liveKey(grant));
  return token ? new LiveBucket((...a) => fetch(...a), grant, token) : null;
}

async function showJob(dir) {
  $("status").textContent = "loading…";
  const recordMd = await get(AUDIT, `${dir}/record.md`);
  if (recordMd === null) throw new Error(`there is no job ${dir}. A job that has just started can take five minutes to appear.`);
  const record = parseRecord(recordMd);
  const outcome = el("section.outcome-box", { hidden: true });
  const root = el("section", { id: "log" });
  main.replaceChildren(showRecord(dir, record), outcome, el("h2", {}, "Log"), root);

  const log = new Log(root);
  const parts = new Parts(get, dir);
  const started = describeDir(dir).at ?? 0;
  const recent = Date.now() - started < LIVE_DAYS * 86_400_000;
  let bucket = recent ? liveBucket(record.grant_id) : null;
  const liveParts = new Parts((_, path) => bucket.get(path), dir);
  const watch = el("p.muted", { hidden: !recent || !record.grant_id || !!bucket },
    "Did you fund this job? ", el("a", { href: watchUrl(record.grant_id, dir) }, "Watch it live"), ", in the browser in which you submitted the grant.");
  root.before(watch);
  $("toggle").addEventListener("click", () => ($("toggle").textContent = log.toggle() ? "Collapse all" : "Expand all"));
  let at = -1;
  let resultSeen;
  $("next-error").addEventListener("click", () => reveal(log.failed[(at = (at + 1) % log.failed.length)]));
  addEventListener("hashchange", revealLinked);
  $("tools").hidden = false;

  /// Everything the worker uploaded for the funder. It replaces the published transcript, which has
  /// less and comes later. If it cannot be read, the published one is still shown.
  let updated = 0;
  let liveError = null;
  const updateLive = async () => {
    if (!bucket) return;
    try {
      await liveParts.poll((part) => {
        if (liveParts.found === 1) {
          log.clear();
          updated = 0; // the status changes too
        }
        log.add({ ...part, live: true });
      });
      liveError = null;
    } catch (e) {
      liveError = e.refused ? null : e;
      if (!e.refused) return;
      localStorage.removeItem(liveKey(record.grant_id));
      bucket = null;
    }
  };

  let running = true;
  const update = async () => {
    // The result first: if it is there, so are all parts, apart from what GitHub still has cached.
    const result = await get(AUDIT, `${dir}/result.md`);
    if (result !== null && outcome.hidden) {
      outcome.replaceChildren(...showResult(result));
      outcome.hidden = false;
    }
    await updateLive();
    if (!liveParts.found) await parts.poll((part) => log.add(part));
    $("next-error").hidden = !log.failed.length;
    $("next-error").textContent = `Next failure (${log.failed.length})`;
    const overdue = Date.now() / 1000 > (record.budget?.deadline ?? 0) + 1800;
    running = result === null && !overdue;
    $("status").replaceChildren(el(running ? "span.badge.live" : "span.badge", {}, running ? "running" : result === null ? "ended without a result" : "finished"),
      liveParts.found ? " live transcript with unpublished parts, only for you as the funder" : running ? " updates with up to five minutes' delay" : "");
    if (!parts.found && !liveParts.found) root.replaceChildren(el("p.muted", { id: "empty" }, running ? "Nothing published yet." : "No transcript was published."));
    else $("empty")?.remove();
    // The last parts may still be cached as missing when the result appears: keep looking until
    // that has expired, unless the job is long over.
    if (result !== null) resultSeen ??= Date.now();
    const more = running || (result !== null && Date.now() < Math.min((record.budget?.deadline ?? 0) * 1000, resultSeen + 6 * POLL_MS));
    if (!more) log.close();
    return more;
  };

  updated = Date.now();
  let more = true;
  const again = async () => {
    if (!document.hidden) {
      try {
        if (Date.now() - updated >= POLL_MS) {
          more = await update();
          updated = Date.now();
        } else {
          await updateLive();
          if (liveParts.found) $("empty")?.remove();
        }
        showError(liveError);
      } catch (e) {
        showError(e);
      }
    }
    if (more) setTimeout(again, bucket && running ? LIVE_POLL_MS : POLL_MS);
  };
  more = await update().then((m) => (showError(liveError), m), (e) => (showError(e), true));
  revealLinked();
  if (more) setTimeout(again, bucket && running ? LIVE_POLL_MS : POLL_MS);
}

keepHandedOver();
const params = new URLSearchParams(location.search);
function show() {
  if (params.has("job")) {
    const dir = cleanDir(params.get("job"));
    return dir ? showJob(dir) : Promise.reject(new Error("the address does not name a job"));
  }
  if (params.has("grant")) {
    const id = cleanGrant(params.get("grant"));
    return id ? showGrant(id) : Promise.reject(new Error("the address does not name a grant"));
  }
  return showJobs();
}
show().catch((e) => {
  $("status").textContent = "";
  showError(e);
});

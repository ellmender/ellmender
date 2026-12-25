// Finding and reading the published records of a job. No DOM here, so that Node can test it.

/// The only repositories shown. Never taken from the URL: a link to this page must not be able to
/// present somebody else's files as the ellmender's.
export const AUDIT = "ellmender/audit";
export const TRANSCRIPTS = "ellmender/transcripts";

/// MAX_ATTEMPTS in crates/supervisor/src/jobs.rs, with room to raise it.
const MAX_ATTEMPTS = 9;
/// How many parts to request at once.
const BATCH = 6;

/// A job folder from the URL, or null. `..` would lead raw.githubusercontent.com to other repositories.
export function cleanDir(text) {
  const dir = (text ?? "").replace(/^\/+|\/+$/g, "");
  const segments = dir.split("/");
  const ok = segments[0] === "jobs" && segments.length > 3 && segments.every((s) => /^[\w.\-[\]]+$/.test(s) && !/^\.+$/.test(s));
  return ok ? dir : null;
}

export const rawUrl = (repo, path) => `https://raw.githubusercontent.com/${repo}/HEAD/${path.split("/").map(encodeURIComponent).join("/")}`;

/// The fields in the name of a job folder (`job_dir` in crates/supervisor/src/audit.rs).
export function describeDir(dir) {
  let m = dir.match(/^jobs\/(\d{4})\/(\d\d)\/(\d\d)\/(\d\d)-(\d\d)Z\/([^/]+)\/([^/]+)\/([^/]+)$/);
  if (m) {
    return { at: Date.UTC(+m[1], m[2] - 1, +m[3], +m[4], +m[5]), who: m[6], repo: m[7], trigger: m[8] };
  }
  m = dir.match(/^jobs\/\d{4}\/\d\d\/(\d+)-[0-9a-f]+$/); // jobs before that scheme
  return m ? { at: m[1] * 1000 } : {};
}

/// Job folders, newest first, from a recursive git tree of the audit repository.
export function jobsInTree(tree) {
  const paths = new Set(tree.map((f) => f.path));
  return [...paths]
    .filter((p) => p.endsWith("/record.md") && cleanDir(p))
    .map((p) => p.slice(0, -"/record.md".length))
    .map((dir) => ({ dir, finished: paths.has(`${dir}/result.md`), ...describeDir(dir) }))
    .sort((a, b) => (b.at ?? 0) - (a.at ?? 0));
}

/// The facts in a record.md: its first JSON block. (User text comes only after it.)
export function parseRecord(md) {
  const m = md.match(/^```json\n([\s\S]*?)\n```$/m);
  return m ? JSON.parse(m[1]) : {};
}

/// Splits a result.md into its list of facts and the AI's summary.
export function parseResult(md) {
  const [head, ...rest] = md.split("\n## Summary\n");
  const facts = [...head.matchAll(/^- ([^:\n]+): (.*)$/gm)].map((m) => [m[1], m[2].replace(/^`(.*)`$/, "$1")]);
  return { facts, summary: rest.join("\n## Summary\n").trim() };
}

/// Reads a job's parts in order, and on later calls of `poll` only the new ones.
///
/// There is no list of parts, because a running or crashed job could not have one: names are
/// tried until one is missing. That needs no GitHub API calls, which are limited to 60 per hour.
export class Parts {
  /// `get(repo, path)` resolves to the text of a file, or null if there is none.
  constructor(get, dir) {
    this.get = get;
    this.dir = dir;
    this.attempt = 1; // the latest with a part
    this.next = new Map(); // attempt → next part
    this.found = 0;
  }

  /// Calls `onPart({repo, path, name, attempt, usage, entries})` for each new part.
  async poll(onPart) {
    // A VM can be lost before it published anything, so look past one attempt without parts.
    for (let a = this.attempt, missing = 0; a <= MAX_ATTEMPTS && missing < 2; a++) {
      const pad = String(a).padStart(2, "0");
      await this.series(a, TRANSCRIPTS, (n) => `${pad}-${String(n).padStart(4, "0")}`, onPart);
      if (this.next.get(a) > 1) {
        this.attempt = a;
        missing = 0;
      } else {
        missing++;
      }
    }
    // Before the transcripts repository existed, transcripts were in the audit log.
    if (!this.found && describeDir(this.dir).who === undefined) {
      await this.series(1, AUDIT, (n) => `transcript-${String(n).padStart(4, "0")}`, onPart);
    }
  }

  async series(attempt, repo, nameOf, onPart) {
    let n = this.next.get(attempt) ?? 1;
    this.next.set(attempt, n);
    for (let size = 1; ; size = BATCH) {
      const names = Array.from({ length: size }, (_, i) => nameOf(n + i));
      const texts = await Promise.all(names.map((name) => this.get(repo, `${this.dir}/${name}.json`)));
      for (const [i, text] of texts.entries()) {
        if (text === null) return;
        const part = JSON.parse(text);
        const entries = Array.isArray(part) ? part : part.transcript;
        this.next.set(attempt, ++n);
        this.found++;
        onPart({ repo, path: `${this.dir}/${names[i]}.json`, name: names[i], attempt, usage: part.usage, entries });
      }
    }
  }
}

/// One line that says what a tool call does.
export function summarize(name, input) {
  const i = input ?? {};
  const line = {
    bash: () => i.command,
    read_file: () => i.path,
    write_file: () => i.path,
    git_clone: () => i.repo,
    git_push: () => `${i.dir} → ${i.branch}${i.force ? " (force)" : ""}`,
    github: () => `${i.method} ${i.path}`,
    finish: () => i.summary,
    receive_warning_from_future_self: () => "after a redaction",
  }[name]?.() ?? (i.action ? [i.action, i.upstream ?? i.name ?? i.repo].filter(Boolean).join(" ") : JSON.stringify(i));
  return String(line).trim().split("\n")[0].slice(0, 300);
}

/// Nested input as a flat list of [dotted name, value].
export function fields(value, prefix = "") {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return [[prefix, value]];
  return Object.entries(value).flatMap(([k, v]) => fields(v, prefix ? `${prefix}.${k}` : k));
}

/// The content of a tool result as text.
export function resultText(content) {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) return content.map((b) => b.text ?? JSON.stringify(b, null, 2)).join("\n");
  return JSON.stringify(content, null, 2) ?? "";
}

/// Splits the output of `bash` into its exit status and streams; anything else is one stream.
/// `status` is null when there is none, and `failed` says whether the call did not succeed.
export function parseOutput(name, text, isError) {
  const m = name === "bash" && text.match(/^exit status: (\S+)\n--- stdout ---\n([\s\S]*)$/);
  if (!m) return { status: null, failed: !!isError || (name === "bash" && text.startsWith("timed out")), streams: [["", text]] };
  const at = m[2].lastIndexOf("\n--- stderr ---\n"); // missing if the output was truncated
  const streams = at < 0 ? [["stdout", m[2]]] : [["stdout", m[2].slice(0, at)], ["stderr", m[2].slice(at + 16)]];
  return { status: m[1], failed: !!isError || m[1] !== "0", streams: streams.filter(([, s]) => s.trim()) };
}

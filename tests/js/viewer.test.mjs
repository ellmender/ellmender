// node --test tests/js/viewer.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { AUDIT, Parts, TRANSCRIPTS, cleanDir, describeDir, fields, jobsInTree, parseOutput, parseRecord, parseResult, summarize } from "../../viewer/transcript.js";

const DIR = "jobs/2026/12/25/00-34Z/alice/hello-world/issue-2";
const OLD = "jobs/2026/12/1798158893-97b5fb484843";

test("only job folders are accepted", () => {
  assert.equal(cleanDir(`/${DIR}/`), DIR);
  assert.equal(cleanDir(OLD), OLD);
  for (const bad of [null, "", "jobs", "grants/a/b/c", "jobs/../../../evil/x", "jobs/a/b/..", "jobs/a/b/%2e%2e", "jobs/a//b", "jobs/a/b/c?x", "jobs\\a/b/c/d"]) {
    assert.equal(cleanDir(bad), null, String(bad));
  }
});

test("job folders are described and listed newest first", () => {
  assert.deepEqual(describeDir(DIR), { at: Date.UTC(2026, 11, 25, 0, 34), who: "alice", repo: "hello-world", trigger: "issue-2" });
  assert.deepEqual(describeDir(OLD), { at: 1798158893000 });
  const tree = ["README.md", "jobs/2026/12/1797789310-ed00d67a8228/record.md", `${DIR}/record.md`, `${DIR}/result.md`].map((path) => ({ path }));
  assert.deepEqual(jobsInTree(tree).map((j) => [j.repo, j.finished]), [["hello-world", true], [undefined, false]]);
});

/// A repository with these files, and a log of what was read from it.
function repo(files) {
  const reads = [];
  return { reads, get: async (r, path) => (reads.push(path), files[`${r}/${path}`] ?? null) };
}
const part = (...entries) => JSON.stringify({ usage: {}, transcript: entries });

test("parts are read in order across attempts, and polling reads only new ones", async () => {
  const files = {};
  for (let i = 1; i <= 9; i++) files[`${TRANSCRIPTS}/${DIR}/01-000${i}.json`] = part(`a${i}`);
  files[`${TRANSCRIPTS}/${DIR}/03-0001.json`] = part("c1"); // attempt 2 was lost before it published anything
  const { get, reads } = repo(files);
  const parts = new Parts(get, DIR);
  const seen = [];
  const poll = () => parts.poll((p) => seen.push(...p.entries));
  await poll();
  assert.deepEqual(seen, ["a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "c1"]);
  reads.length = 0;
  await poll();
  assert.equal(seen.length, 10);
  assert.ok(reads.length <= 3, reads.join());
  files[`${TRANSCRIPTS}/${DIR}/03-0002.json`] = part("c2");
  await poll();
  assert.equal(seen.at(-1), "c2");
});

test("a failed request does not lose or repeat parts", async () => {
  const files = { [`${TRANSCRIPTS}/${DIR}/01-0001.json`]: part("a"), [`${TRANSCRIPTS}/${DIR}/01-0002.json`]: part("b") };
  const { get } = repo(files);
  let down = true;
  const parts = new Parts((r, p) => (down && p.endsWith("01-0002.json") ? Promise.reject(new Error("503")) : get(r, p)), DIR);
  const seen = [];
  await assert.rejects(parts.poll((p) => seen.push(...p.entries)));
  down = false;
  await parts.poll((p) => seen.push(...p.entries));
  assert.deepEqual(seen, ["a", "b"]);
});

test("old transcripts are found in the audit log", async () => {
  const { get } = repo({ [`${AUDIT}/${OLD}/transcript-0001.json`]: '["x"]', [`${AUDIT}/${OLD}/transcript-0002.json`]: '["y"]' });
  const seen = [];
  await new Parts(get, OLD).poll((p) => seen.push(...p.entries));
  assert.deepEqual(seen, ["x", "y"]);
});

test("records and results are parsed", () => {
  assert.deepEqual(parseRecord('# job\n\n```json\n{\n  "repo": "o/r"\n}\n```\n\n`````text\n```json\n{"repo": "fake"}\n```\n`````\n'), { repo: "o/r" });
  assert.deepEqual(parseResult("# Result\n\n- compute: 2 min\n- attested proxy: `x y`\n\n## Summary\n\nDone.\n\n## Summary\n\nmore\n"),
    { facts: [["compute", "2 min"], ["attested proxy", "x y"]], summary: "Done.\n\n## Summary\n\nmore" });
});

test("tool calls and their output", () => {
  assert.equal(summarize("bash", { command: "ls\npwd" }), "ls");
  assert.equal(summarize("git_push", { dir: "a", branch: "b" }), "a → b");
  assert.equal(summarize("org_action", { action: "fork", upstream: "x/y", rationale: "…" }), "fork x/y");
  assert.equal(summarize("receive_warning_from_future_self", {}), "after a redaction");
  assert.equal(summarize("future_tool", { a: 1 }), '{"a":1}');
  assert.deepEqual(fields({ a: 1, body: { title: "t", labels: ["x"] } }), [["a", 1], ["body.title", "t"], ["body.labels", ["x"]]]);
  const bash = (out, err, status = 0) => parseOutput("bash", `exit status: ${status}\n--- stdout ---\n${out}\n--- stderr ---\n${err}`, false);
  assert.deepEqual(bash("hi\n", ""), { status: "0", failed: false, streams: [["stdout", "hi\n"]] });
  assert.deepEqual(bash("", "no\n", 2), { status: "2", failed: true, streams: [["stderr", "no\n"]] });
  assert.equal(parseOutput("bash", "exit status: 0\n--- stdout ---\nlong\n…[output truncated]", false).streams.length, 1);
  assert.equal(parseOutput("bash", "timed out after 5s", false).failed, true);
  assert.deepEqual(parseOutput("github", "exit status: 1", false), { status: null, failed: false, streams: [["", "exit status: 1"]] });
});

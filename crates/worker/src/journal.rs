//! The part of the transcript that exists only in this VM, and when it has to leave.
//!
//! Invariant: nothing outside the job's VMs changes before the transcript that led to the change
//! is published. Entries collect here and are flushed (one file, one commit in the transcripts
//! repository) right before a tool call with an external effect, before organization actions, and
//! when the job ends. A crash loses only steps that had no external effect, together with their
//! usage.
//!
//! Until an entry is published, the model can take it back (`redact`): a tool may have returned
//! private information. That also removes it from the model's own conversation, so the transcript
//! remains a complete account of what the model acts on. By the invariant, a removed entry cannot
//! have led to a change outside the job's VMs. If the model asked for a removal that failed, no
//! other tool runs until one succeeds; should the job end first, everything unpublished is removed.

use anyhow::{ensure, Context, Result};
use ellmender_core::llm::{Message, Usage};
use ellmender_core::protocol::JobSpec;
use ellmender_core::transcript;
use serde_json::{json, Value};

use crate::supervisor::Supervisor;

/// Flush at this size even without an external effect, to keep files and commits manageable.
const MAX_UNSENT_BYTES: usize = 2_500_000;

/// The tool with which the model removes entries (defined in `tools.rs`).
pub const REDACT: &str = "redact_info";
/// The call that takes the place of what was removed. It is not a real tool.
const WARNING: &str = "receive_warning_from_future_self";
/// Added to the warning when the model wanted to remove more than it can.
const ALREADY_PUBLIC: &str = "(Note from the worker: the removal reached back only to this point. Everything above was already \
    published and stays public. If there is private information in it, do not repeat it, and tell the operator in the \
    thread, without details, that this job's transcript needs their attention.)";

pub struct Journal {
    job_id: String,
    repo: String,
    dir: String,
    attempt: u32,
    parts: u32,
    entries: Vec<Value>,
    sent: usize,
    unsent_bytes: usize,
    /// A redaction was refused, so the unpublished entries contain something private.
    held: bool,
    pub usage: Usage,
}

impl Journal {
    pub fn new(spec: &JobSpec) -> Self {
        Self::at(&spec.job_id, &spec.transcripts_repo, &spec.transcripts_dir, spec.attempt)
    }

    pub fn at(job_id: &str, repo: &str, dir: &str, attempt: u32) -> Self {
        Self {
            job_id: job_id.into(),
            repo: repo.into(),
            dir: dir.into(),
            attempt,
            parts: 0,
            entries: vec![],
            sent: 0,
            unsent_bytes: 0,
            held: false,
            usage: Usage::default(),
        }
    }

    /// Add an entry and return its index.
    pub fn push(&mut self, entry: Value) -> usize {
        self.unsent_bytes += entry.to_string().len();
        self.entries.push(entry);
        self.entries.len() - 1
    }

    #[cfg(test)]
    pub fn all(&self) -> &[Value] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub fn is_sent(&self, index: usize) -> bool {
        index < self.sent
    }

    pub fn is_large(&self) -> bool {
        self.unsent_bytes > MAX_UNSENT_BYTES
    }

    /// The entries that are part of the conversation with the model.
    pub fn conversation(&self) -> impl Iterator<Item = &Value> {
        self.entries.iter().filter(|e| e["role"] != "system")
    }

    /// The conversation as messages for the model: consecutive entries of a role are one message.
    pub fn messages(&self) -> Vec<Message> {
        let mut messages: Vec<Message> = Vec::new();
        for entry in self.conversation() {
            match messages.last_mut() {
                Some(Message { role, content: Value::Array(blocks) }) if entry["role"] == role.as_str() => {
                    blocks.extend(blocks_of(entry).iter().cloned());
                }
                _ => messages.push(Message {
                    role: entry["role"].as_str().unwrap_or_default().into(),
                    content: entry["content"].clone(),
                }),
            }
        }
        messages
    }

    /// Carry out a call of `redact_info`, which must be in the last turn of the model: remove
    /// everything after the message it names, including the call itself, and put a warning in its
    /// place. What is published stays. On an error nothing was removed; if there is something to
    /// remove, the journal is then held (`check_not_held`).
    pub fn redact(&mut self, input: &Value) -> Result<()> {
        let asking = self.turns_asking_for_redaction();
        self.held = (self.sent..self.entries.len()).any(|i| !asking[i]);
        self.try_redact(input, &asking)?;
        self.held = false;
        Ok(())
    }

    /// To be checked before every call of another tool.
    pub fn check_not_held(&self) -> Result<()> {
        ensure!(
            !self.held,
            "not run, because your last {REDACT} call failed and the private information is still there. Call {REDACT} again first. \
             If you cannot find a better quote, quote the beginning of the task: that removes everything not yet published"
        );
        Ok(())
    }

    fn try_redact(&mut self, input: &Value, asking: &[bool]) -> Result<()> {
        let anchor = input["back_until_excluding_message_containing_this_text"].as_str().unwrap_or_default();
        let warning = input["message_to_earlier_self"].as_str().unwrap_or_default();
        ensure!(!anchor.trim().is_empty(), "back_until_excluding_message_containing_this_text is required; nothing was removed");
        ensure!(!warning.trim().is_empty(), "message_to_earlier_self is required; nothing was removed");

        // Turns that ask for a redaction quote the text themselves, so they don't count.
        let found = (0..self.entries.len())
            .find(|&i| !asking[i] && has_text(&self.entries[i]["content"], anchor))
            .context("no earlier message contains that text, so nothing was removed. Quote a short, exact piece of the last \
                message to keep: something you said, an input value of a tool call such as a path or command, or a tool result, but not a script \
                that made the calls")?;
        // The first match: removing too much costs some work, removing too little could publish a secret.
        let keep = (found + 1).max(self.sent);
        let clamped = keep > found + 1;
        let removable = (keep..self.entries.len()).any(|i| !asking[i]);
        ensure!(removable || !clamped, "nothing was removed: everything since that message is already published. {ALREADY_PUBLIC}");
        ensure!(
            removable,
            "nothing was removed: that text is in the latest message, and the message with the text is kept. Quote the last \
             message to keep, which comes before the private information"
        );

        let count = (keep..self.entries.len()).filter(|&i| !asking[i]).count();
        let removed = self.entries.split_off(keep);
        let mut tools: Vec<&str> =
            removed.iter().flat_map(blocks_of).filter(|b| b["type"] == "tool_use").filter_map(|b| b["name"].as_str()).filter(|n| *n != REDACT).collect();
        tools.sort();
        tools.dedup();
        let tools = if tools.is_empty() { String::new() } else { format!(", with calls of {}", tools.join(", ")) };

        // For readers only; the model does not see it.
        let note = format!("The AI removed private information here with {REDACT}: {count} transcript entries{tools}. Their content was not published.");
        self.complete_calls();
        self.entries.push(json!({"role": "system", "content": note}));
        let id = format!("warning-{}", self.entries.len());
        let warning = if clamped { format!("{warning}\n\n{ALREADY_PUBLIC}") } else { warning.into() };
        self.entries.push(json!({"role": "assistant", "content": [{"type": "tool_use", "id": id, "name": WARNING, "input": {}}]}));
        self.entries.push(json!({"role": "user", "content": [{"type": "tool_result", "tool_use_id": id, "content": warning, "is_error": false}]}));
        self.count_unsent();
        Ok(())
    }

    /// The job ends while the journal is held: remove everything unpublished, except why it ended.
    fn remove_unsent(&mut self) {
        let removed = self.entries.split_off(self.sent);
        self.complete_calls();
        let note = format!(
            "The AI tried to remove private information with {REDACT}, but the job ended before that succeeded. All {} transcript entries that \
             were not published yet were removed.",
            removed.len()
        );
        self.entries.push(json!({"role": "system", "content": note}));
        self.entries.extend(removed.into_iter().last().filter(|e| e["role"] == "system"));
        self.count_unsent();
        self.held = false;
    }

    /// Every call that is kept needs a result.
    fn complete_calls(&mut self) {
        for id in self.calls_without_result() {
            let text = "The call ran, but its result was removed with redact_info.";
            self.entries.push(json!({"role": "user", "content": [{"type": "tool_result", "tool_use_id": id, "content": text, "is_error": false}]}));
        }
    }

    /// For each entry, whether it belongs to a turn of the model with a call of `redact_info`, or
    /// to the answer (such a turn that is still here was refused).
    fn turns_asking_for_redaction(&self) -> Vec<bool> {
        let mut marks = Vec::with_capacity(self.entries.len());
        let mut asked = false;
        for turn in self.entries.chunk_by(|a, b| a["role"] == b["role"]) {
            let asks = turn.iter().flat_map(blocks_of).any(|b| b["type"] == "tool_use" && b["name"] == REDACT);
            marks.resize(marks.len() + turn.len(), asks || (asked && turn[0]["role"] == "user"));
            asked = asks;
        }
        marks
    }

    /// Ids of the calls in the model's last turn that have no result.
    fn calls_without_result(&self) -> Vec<String> {
        let last = self.entries.iter().rposition(|e| e["role"] == "assistant").map_or(0, |i| i + 1);
        let start = self.entries[..last].iter().rposition(|e| e["role"] != "assistant").map_or(0, |i| i + 1);
        let answered = |id: &Value| self.entries[last..].iter().flat_map(blocks_of).any(|b| &b["tool_use_id"] == id);
        let calls = self.entries[start..last].iter().flat_map(blocks_of).filter(|b| b["type"] == "tool_use");
        calls.filter(|b| !answered(&b["id"])).filter_map(|b| b["id"].as_str().map(str::to_owned)).collect()
    }

    fn count_unsent(&mut self) {
        self.unsent_bytes = self.entries[self.sent..].iter().map(|e| e.to_string().len()).sum();
    }

    /// Publish everything not yet published. When this returns `Ok`, it is on GitHub. On an error
    /// the entries stay unsent, and the next flush writes the same file.
    pub async fn flush(&mut self, sup: &Supervisor) -> Result<()> {
        if self.held {
            self.remove_unsent(); // no tool runs while it is held, so the job is ending
        }
        self.flush_before(sup, self.entries.len()).await
    }

    /// Like `flush`, but only up to (excluding) the entry with this index.
    pub async fn flush_before(&mut self, sup: &Supervisor, end: usize) -> Result<()> {
        self.check_not_held()?;
        if self.sent >= end {
            return Ok(());
        }
        let path = transcript::path(&self.dir, self.attempt, self.parts + 1);
        let content = transcript::render(&self.usage, &self.entries[self.sent..end]);
        let gh = sup.transcripts().await?;
        gh.create_file(&self.repo, &path, &content, &format!("job {}: transcript", self.job_id)).await.context("publishing the transcript")?;
        self.parts += 1;
        self.sent = end;
        self.count_unsent();
        Ok(())
    }
}

fn blocks_of(entry: &Value) -> &[Value] {
    entry["content"].as_array().map_or(&[], Vec::as_slice)
}

/// Whether any string in `v` contains `text`.
fn has_text(v: &Value, text: &str) -> bool {
    match v {
        Value::String(s) => s.contains(text),
        Value::Array(a) => a.iter().any(|v| has_text(v, text)),
        Value::Object(o) => o.values().any(|v| has_text(v, text)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn journal(entries: Vec<Value>) -> Journal {
        let mut j = Journal::at("j", "o/t", "d", 1);
        for e in entries {
            j.push(e);
        }
        j
    }
    fn said(text: &str) -> Value {
        json!({"role": "assistant", "content": [{"type": "text", "text": text}]})
    }
    fn call(id: &str, name: &str, input: Value) -> Value {
        json!({"role": "assistant", "content": [{"type": "tool_use", "id": id, "name": name, "input": input}]})
    }
    fn result(id: &str, text: &str) -> Value {
        json!({"role": "user", "content": [{"type": "tool_result", "tool_use_id": id, "content": text, "is_error": false}]})
    }
    fn ask(anchor: &str) -> Value {
        json!({"back_until_excluding_message_containing_this_text": anchor, "message_to_earlier_self": "Do not read b."})
    }
    /// The model asks for a redaction, and the worker carries it out.
    fn redact(j: &mut Journal, anchor: &str) -> Result<()> {
        j.push(call("r", REDACT, ask(anchor)));
        j.redact(&ask(anchor))
    }
    fn start() -> Vec<Value> {
        vec![
            json!({"role": "user", "content": [{"type": "text", "text": "the task"}]}),
            call("1", "read_file", json!({"path": "a"})),
            result("1", "content of a"),
            call("2", "read_file", json!({"path": "b"})),
            result("2", "password: hunter2"),
        ]
    }
    fn text(j: &Journal) -> String {
        json!(j.entries).to_string()
    }
    /// The APIs need a result for every call, right after it.
    fn assert_valid(j: &Journal) {
        let messages = j.messages();
        for (i, m) in messages.iter().enumerate() {
            assert_eq!(m.role, if i % 2 == 0 { "user" } else { "assistant" });
            let ids = |m: &Message, kind: &str, key: &str| -> Vec<Value> {
                m.content.as_array().unwrap().iter().filter(|b| b["type"] == kind).map(|b| b[key].clone()).collect()
            };
            if m.role == "assistant" {
                let mut results = ids(&messages[i + 1], "tool_result", "tool_use_id");
                let mut calls = ids(m, "tool_use", "id");
                results.sort_by_key(Value::to_string);
                calls.sort_by_key(Value::to_string);
                assert_eq!(calls, results);
            }
        }
    }

    #[test]
    fn a_redaction_leaves_only_the_warning() {
        let mut j = journal(start());
        j.push(json!({"role": "assistant", "content": [{"type": "reasoning_summary", "text": "hunter2 is a password. Back to content of a."}]}));
        redact(&mut j, "content of a").unwrap();
        assert!(!text(&j).contains("hunter2"));
        assert_eq!(j.entries[..3], start()[..3]);
        let note = j.entries[3]["content"].as_str().unwrap();
        assert!(note.contains("2 transcript entries, with calls of read_file."), "{note}");
        let messages = j.messages();
        assert_eq!(messages.len(), 5, "the note is not for the model");
        assert_eq!(messages[3].content[0]["name"], WARNING);
        assert_eq!(messages[3].content[0]["input"], json!({}));
        assert_eq!(messages[4].content[0]["content"], "Do not read b.");
        assert_valid(&j);
        assert_eq!(j.unsent_bytes, j.entries.iter().map(|e| e.to_string().len()).sum::<usize>());

        // The conversation goes on, and can be redacted again.
        j.push(call("3", "read_file", json!({"path": "c"})));
        j.push(result("3", "another secret"));
        redact(&mut j, "Do not read b.").unwrap();
        assert!(!text(&j).contains("another secret"));
        assert_valid(&j);
    }

    #[test]
    fn a_kept_call_gets_a_result() {
        // One turn with two calls, of which the second returned something private.
        let mut j = journal(vec![start().remove(0)]);
        let calls = [call("a", "read_file", json!({"path": "x"})), call("b", "bash", json!({"command": "curl y"}))];
        j.push(json!({"role": "assistant", "content": [calls[0]["content"][0], calls[1]["content"][0]]}));
        j.push(result("a", "harmless"));
        j.push(result("b", "hunter2"));
        redact(&mut j, "harmless").unwrap();
        assert!(!text(&j).contains("hunter2"));
        assert_eq!(j.entries[3]["content"][0]["tool_use_id"], "b");
        assert_valid(&j);
    }

    #[test]
    fn what_is_published_stays() {
        let mut j = journal(start());
        j.sent = 4; // up to the second call
        redact(&mut j, "the task").unwrap();
        assert_eq!(j.entries[..4], start()[..4]);
        assert!(!text(&j).contains("hunter2"));
        assert!(j.entries.last().unwrap()["content"][0]["content"].as_str().unwrap().contains("already published"));
        assert_valid(&j);

        let mut j = journal(start());
        j.sent = 5;
        let e = redact(&mut j, "content of a").unwrap_err().to_string();
        assert!(e.contains("already published"), "{e}");
    }

    #[test]
    fn a_redaction_that_would_miss_the_private_part_is_refused() {
        let mut j = journal(start());
        for (anchor, why) in [("hunter2", "comes before"), ("hunter2", "comes before"), ("contents of a", "no earlier message"), (" ", "required")] {
            // Neither the announcement nor the failed calls before count as the message to keep.
            j.push(said(&format!("I will go back to: {anchor}")));
            let e = redact(&mut j, anchor).unwrap_err().to_string();
            assert!(e.contains(why), "{anchor}: {e}");
            assert!(!e.contains("hunter2"), "errors may be published");
            assert!(j.check_not_held().is_err());
            j.push(result("r", &e));
        }
        assert!(j.redact(&json!({"back_until_excluding_message_containing_this_text": "the task"})).is_err());
        j.push(call("r", REDACT, ask("content of a")));
        j.redact(&ask("content of a")).unwrap();
        assert!(j.check_not_held().is_ok());
        assert!(!text(&j).contains("hunter2"));
        assert_valid(&j);
    }

    #[test]
    fn a_job_that_ends_after_a_failed_redaction_publishes_nothing_private() {
        let mut j = journal(start());
        j.sent = 4;
        assert!(redact(&mut j, "wrong quote").is_err());
        j.push(json!({"role": "system", "content": "worker error: x"}));
        j.remove_unsent();
        assert!(!text(&j).contains("hunter2"));
        assert_eq!(j.entries.last().unwrap()["content"], "worker error: x");
        assert_valid(&j);
        assert!(j.check_not_held().is_ok());

        // With nothing left to remove, a refusal must not block the job.
        let mut j = journal(start());
        j.sent = 5;
        assert!(redact(&mut j, "wrong quote").is_err());
        assert!(j.check_not_held().is_ok());
    }

    #[test]
    fn messages_are_the_conversation() {
        let mut j = journal(start());
        j.push(json!({"role": "assistant", "content": [
            {"type": "thinking", "thinking": "", "signature": "s"}, {"type": "tool_use", "id": "3", "name": "bash", "input": {}},
            {"type": "tool_use", "id": "4", "name": "bash", "input": {}}]}));
        j.push(result("3", "x"));
        j.push(result("4", "y"));
        let messages = j.messages();
        assert_eq!(messages.len(), 7);
        assert_eq!(messages[5].content, j.entries[5]["content"], "unchanged");
        assert_eq!(messages[6].content.as_array().unwrap().len(), 2, "all results of a turn are one message");
    }
}

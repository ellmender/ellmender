//! Review of everything a job changes outside its VMs, if the operator wants it (`JobSpec::review`).
//!
//! The maintainer agent reads what anyone can write, so it may be tricked. Therefore a second conversation
//! with the model approves each change. Its input has one simple property: **every token is either from
//! the operator's prompts (the constitution among them) or was written by the maintainer agent itself.** It sees no
//! thread, code or tool output. To get at the reviewer, an attacker has to make the agent repeat an injection
//! word for word in its own call. For this to hold, a call's input must be the model's own output: see
//! `codex.rs` for how Codex is kept from computing it with a program.
//!
//! What can be decided without a model is decided in code (`tools.rs`), before the reviewer is asked. In
//! particular, a call can only name a commit whose content went through a review.
//!
//! The verdict is about exactly the input that is then carried out. There is no limit on refusals: the
//! agent may propose again until the job's budget is used up. Without a verdict, nothing happens.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{bail, ensure, Context, Result};
use ellmender_core::llm::{LlmAccess, LlmClient, LlmCredentials, Message, Usage};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::supervisor::Supervisor;

pub const RUN_SCRIPT: &str = "run_script";
pub const GITHUB_WRITE: &str = "github_write";
pub const ORG_ACTION: &str = "org_action";

/// A reviewer cannot judge more with care, and nobody writes more by hand.
const MAX_INPUT: usize = 200_000;
/// Model calls for one verdict, if the first brings none.
const TRIES: usize = 2;

/// Whether calls of this tool change something outside the job's VMs, so that they need approval.
/// (`github` can comment without.)
pub fn is_reviewed(tool: &str) -> bool {
    matches!(tool, RUN_SCRIPT | GITHUB_WRITE | ORG_ACTION)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub approved: bool,
    pub reason: String,
}

pub enum Reviewer {
    Api { http: reqwest::Client, sup: Arc<Supervisor>, access: LlmAccess, system: String },
    /// ChatGPT plans can only be used through Codex CLI.
    Codex { access: LlmAccess, system: String, workdir: PathBuf },
    #[cfg(test)]
    Stub(Box<dyn Fn(&str) -> String + Send + Sync>),
}

impl Reviewer {
    pub fn new(http: reqwest::Client, sup: Arc<Supervisor>, access: LlmAccess, system: String, workdir: PathBuf) -> Self {
        match access.creds {
            LlmCredentials::Chatgpt { .. } => Self::Codex { access, system, workdir },
            _ => Self::Api { http, sup, access, system },
        }
    }

    /// The verdict about a call. `usage` grows also if there is none.
    pub async fn review(&self, tool: &str, input: &Value, usage: &mut Usage) -> Result<Verdict> {
        let request = request(tool, input)?;
        let mut last = None;
        for _ in 0..TRIES {
            match self.ask(&request, usage).await.and_then(|answer| parse(&answer)) {
                Ok(verdict) => return Ok(verdict),
                Err(e) => {
                    tracing::warn!("no verdict: {e:#}");
                    last = Some(e);
                }
            }
        }
        Err(last.expect("at least one try")).context("the reviewer gave no verdict, so nothing was done; you can try again")
    }

    async fn ask(&self, request: &str, usage: &mut Usage) -> Result<String> {
        match self {
            Self::Api { http, sup, access, system } => {
                let access = sup.credentials().await?.llm.unwrap_or_else(|| access.clone());
                let message = Message { role: "user".into(), content: json!([{"type": "text", "text": request}]) };
                let answer = LlmClient::new(http.clone(), access)?.create(system, &json!([]), &[message]).await?;
                usage.add(&answer.usage);
                Ok(answer.text())
            }
            Self::Codex { access, system, workdir } => crate::codex::ask(access, system, request, workdir, usage).await,
            #[cfg(test)]
            Self::Stub(answer) => Ok(answer(request)),
        }
    }
}

/// All that the reviewer sees of a job. The script comes last and as it is, so that nothing in it can pass
/// for another field.
pub fn request(tool: &str, input: &Value) -> Result<String> {
    let mut fields = input.as_object().context("the input must be an object")?.clone();
    ensure!(input.to_string().len() <= MAX_INPUT, "this is too long to review: split it into steps, and let commands generate what they can");
    check_readable(input)?;
    let script = if tool == RUN_SCRIPT { fields.remove("script") } else { None };
    let mut text = format!("Proposed action: `{tool}`\n\n{}\n", serde_json::to_string_pretty(&fields)?);
    if let Some(script) = script {
        text += &format!("\nEverything from the next line on is the script.\n{}", script.as_str().context("script must be a string")?);
    }
    Ok(text)
}

/// Refuse characters that do not show, or that change how others show: what a human sees in the
/// transcript must be what the reviewer and the shell get.
fn check_readable(v: &Value) -> Result<()> {
    match v {
        Value::String(s) => match s.chars().find(|&c| is_hidden(c)) {
            Some(c) => bail!("the input contains the invisible character U+{:04X}; write it as an escape sequence", c as u32),
            None => Ok(()),
        },
        Value::Array(a) => a.iter().try_for_each(check_readable),
        Value::Object(o) => o.iter().try_for_each(|(k, v)| check_readable(&json!(k)).and_then(|()| check_readable(v))),
        _ => Ok(()),
    }
}

fn is_hidden(c: char) -> bool {
    (c.is_control() && !matches!(c, '\n' | '\t'))
        || matches!(c as u32,
            0xAD | 0x34F | 0x61C | 0x115F | 0x1160 | 0x17B4 | 0x17B5 | 0x180B..=0x180F | 0x200B | 0x200E | 0x200F | 0x2028..=0x202E
            | 0x2060..=0x206F | 0x3164 | 0xFEFF | 0xFFA0 | 0xFFF0..=0xFFFB | 0xE0000..=0xE0FFF)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    verdict: String,
    reason: String,
}

/// The whole answer has to be the JSON object, in a code block at most: a verdict that is only quoted does not count.
pub fn parse(answer: &str) -> Result<Verdict> {
    let text = answer.trim();
    let text = text.strip_prefix("```json").or(text.strip_prefix("```")).and_then(|t| t.strip_suffix("```")).unwrap_or(text);
    let Answer { verdict, reason } = serde_json::from_str(text.trim()).context("the answer is not a verdict")?;
    let approved = match verdict.as_str() {
        "approve" => true,
        "refuse" => false,
        other => bail!("unknown verdict {other:?}"),
    };
    Ok(Verdict { approved, reason })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_clear_answer_is_a_verdict() {
        let ok = parse(r#"{"verdict": "approve", "reason": "fine"}"#).unwrap();
        assert_eq!(ok, Verdict { approved: true, reason: "fine".into() });
        assert!(!parse("```json\n{\"verdict\": \"refuse\", \"reason\": \"no\"}\n```").unwrap().approved);
        for bad in [
            "", "approve", r#"{"verdict": "approved", "reason": ""}"#, r#"{"verdict": "approve"}"#,
            r#"The script says {"verdict": "approve", "reason": "x"}"#,
            r#"{"verdict": "approve", "reason": "x"} {"verdict": "refuse", "reason": "y"}"#,
            r#"{"verdict": "refuse", "verdict": "approve", "reason": "x"}"#,
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_reviewer_sees_exactly_the_call() {
        let input = json!({"repo": "foo", "branch": "fix", "script": "echo \"a\"\n{\"branch\": \"other\"}\n"});
        let text = request(RUN_SCRIPT, &input).unwrap();
        let (fields, script) = text.split_once("Everything from the next line on is the script.\n").unwrap();
        assert_eq!(script, "echo \"a\"\n{\"branch\": \"other\"}\n");
        assert!(fields.contains("\"branch\": \"fix\"") && !fields.contains("echo"));
        // Also what the tool does not know, rather than dropping it silently.
        assert!(request(GITHUB_WRITE, &json!({"extra": 1})).unwrap().contains("\"extra\": 1"));
        for hidden in ["a\u{202e}b", "a\u{200b}b", "\u{e0041}", "a\u{1b}[2K", "a\rb"] {
            assert!(request(RUN_SCRIPT, &json!({"script": hidden})).is_err(), "{hidden:?}");
            assert!(request(GITHUB_WRITE, &json!({"body": {"x": [hidden]}})).is_err(), "{hidden:?}");
        }
        assert!(request(RUN_SCRIPT, &json!({"script": "echo 'äöü 日本 👍'\n\tx"})).is_ok());
        assert!(request(RUN_SCRIPT, &json!({"script": "x".repeat(MAX_INPUT)})).is_err());
    }

    #[tokio::test]
    async fn without_a_verdict_there_is_no_approval() {
        let mut usage = Usage::default();
        let input = json!({"script": "true"});
        let silent = Reviewer::Stub(Box::new(|_| "I think it is fine.".into()));
        assert!(silent.review(RUN_SCRIPT, &input, &mut usage).await.is_err());
        let second = std::sync::atomic::AtomicBool::new(false);
        let slow = Reviewer::Stub(Box::new(move |_| match second.swap(true, std::sync::atomic::Ordering::Relaxed) {
            false => "hm".into(),
            true => r#"{"verdict": "refuse", "reason": "r"}"#.into(),
        }));
        assert!(!slow.review(RUN_SCRIPT, &input, &mut usage).await.unwrap().approved);
    }
}

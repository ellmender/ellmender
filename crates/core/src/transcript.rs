//! The published transcripts: the `transcripts` repository of the organization.
//!
//! A job's proxy VM writes them itself, with a token for that repository only. The supervisor
//! reads them back only when a proxy VM was lost, to settle its usage and to brief its successor.
//!
//! Each flush is one file, `<job>/<attempt>-<part>.json`, and one commit. `<job>` is the same folder
//! as in the audit log (`job_dir` in the supervisor's `audit.rs`).

use anyhow::{Context, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::github::{has_status, Gh};
use crate::llm::Usage;

/// One flushed part of a transcript.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Part {
    /// Usage of this attempt (proxy VM) up to here.
    pub usage: Usage,
    pub transcript: Vec<Value>,
}

/// Names sort in the order the parts were written.
pub fn path(dir: &str, attempt: u32, part: u32) -> String {
    format!("{dir}/{attempt:02}-{part:04}.json")
}

/// The page that shows all parts of a job's transcript.
pub fn url(repo: &str, dir: &str) -> String {
    format!("https://github.com/{repo}/tree/HEAD/{dir}")
}

/// The line that links a commit to the job that made it, in the form of a git trailer.
pub fn commit_trailer(repo: &str, dir: &str) -> String {
    format!("Ellmender-Transcript: {}", url(repo, dir))
}

/// JSON with one entry per line.
pub fn render(usage: &Usage, entries: &[Value]) -> String {
    let lines: Vec<String> = entries.iter().map(Value::to_string).collect();
    format!("{{\"usage\":{},\"transcript\":[\n{}\n]}}\n", serde_json::json!(usage), lines.join(",\n"))
}

/// The published parts of a job, oldest first, as (name, blob id).
async fn list(gh: &Gh, repo: &str, dir: &str) -> Result<Vec<(String, String)>> {
    let listing = match gh.get(&format!("/repos/{repo}/contents/{dir}")).await {
        Ok(v) => v,
        Err(e) if has_status(&e, 404) => return Ok(vec![]), // nothing published yet
        Err(e) => return Err(e),
    };
    let field = |f: &Value, k: &str| f[k].as_str().unwrap_or_default().to_owned();
    let files = listing.as_array().context("transcript directory")?;
    let mut parts: Vec<_> = files.iter().map(|f| (field(f, "name"), field(f, "sha"))).filter(|(n, _)| n.ends_with(".json")).collect();
    parts.sort();
    Ok(parts)
}

async fn read(gh: &Gh, repo: &str, blob: &str) -> Result<Part> {
    // Unlike the contents API, this one also returns files over 1 MB.
    let v = gh.get(&format!("/repos/{repo}/git/blobs/{blob}")).await?;
    let b64: String = v["content"].as_str().context("blob content")?.split_whitespace().collect();
    Ok(serde_json::from_slice(&base64::engine::general_purpose::STANDARD.decode(b64)?)?)
}

/// The usage of an attempt as of its last flush.
pub async fn usage(gh: &Gh, repo: &str, dir: &str, attempt: u32) -> Result<Usage> {
    let prefix = format!("{attempt:02}-");
    match list(gh, repo, dir).await?.iter().rfind(|(name, _)| name.starts_with(&prefix)) {
        Some((_, blob)) => Ok(read(gh, repo, blob).await?.usage),
        None => Ok(Usage::default()),
    }
}

/// The most recent entries of a job, from as many parts as it takes to get `min_bytes` of them.
pub async fn tail(gh: &Gh, repo: &str, dir: &str, min_bytes: usize) -> Result<Vec<Value>> {
    let mut tail = Vec::new();
    let mut size = 0;
    for (_, blob) in list(gh, repo, dir).await?.iter().rev() {
        let mut entries = read(gh, repo, blob).await?.transcript;
        size += entries.iter().map(|e| e.to_string().len()).sum::<usize>();
        entries.append(&mut tail);
        tail = entries;
        if size >= min_bytes {
            break;
        }
    }
    Ok(tail)
}

/// A condensed, text-only account of a transcript, for a model that continues the work in a new
/// conversation. Thinking blocks are left out (they cannot be replayed there anyway). The longest
/// texts are cut; `detail` multiplies how much of them stays. Keeps the last `max_bytes`.
pub fn condense<'a>(entries: impl IntoIterator<Item = &'a Value>, max_bytes: usize, detail: usize) -> String {
    let clip = |s: &str, n: usize| match s.char_indices().nth(n * detail) {
        Some((end, _)) => format!("{}…", &s[..end]),
        None => s.to_string(),
    };
    let mut lines: Vec<String> = Vec::new();
    for m in entries {
        let role = m["role"].as_str().unwrap_or("?");
        let blocks = match &m["content"] {
            Value::Array(a) => a.clone(),
            Value::String(s) => vec![json!({"type": "text", "text": s})],
            _ => vec![],
        };
        for b in blocks {
            let line = match b["type"].as_str() {
                Some("text") => format!("[{role}] {}", clip(b["text"].as_str().unwrap_or_default(), 1500)),
                Some("tool_use") => format!("[{role} → {}] {}", b["name"].as_str().unwrap_or("?"), clip(&b["input"].to_string(), 600)),
                Some("tool_result") => {
                    let c = match &b["content"] { Value::String(s) => s.clone(), other => other.to_string() };
                    format!("[result] {}", clip(&c, 400))
                }
                _ => continue,
            };
            lines.push(line);
        }
    }
    // Keep the most recent part that fits.
    let mut out: Vec<String> = Vec::new();
    let mut used = 0;
    for l in lines.into_iter().rev() {
        if used + l.len() > max_bytes {
            out.push("[… earlier steps omitted …]".into());
            break;
        }
        used += l.len() + 1;
        out.push(l);
    }
    out.reverse();
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn parts_have_one_entry_per_line_and_sort() {
        let entries = vec![json!({"role": "user", "content": "a\nb"}), json!({"role": "assistant", "content": []})];
        let usage = Usage { output_tokens: 7, ..Default::default() };
        let text = render(&usage, &entries);
        assert_eq!(text.lines().count(), 4);
        assert_eq!(serde_json::from_str::<Part>(&text).unwrap(), Part { usage, transcript: entries });
        assert!(path("d", 1, 12) < path("d", 2, 1) && path("d", 2, 9) < path("d", 2, 10));
    }

    #[test]
    fn condensing_keeps_recent_steps() {
        let tail: Vec<Value> = (0..50)
            .map(|i| json!({"role": "assistant", "content": [
                {"type": "thinking", "thinking": "secret"},
                {"type": "text", "text": format!("step {i}")},
                {"type": "tool_use", "id": "t", "name": "bash", "input": {"command": "ls"}}
            ]}))
            .collect();
        let ctx = condense(&tail, 300, 1);
        assert!(ctx.contains("step 49"));
        assert!(!ctx.contains("step 0\n"));
        assert!(!ctx.contains("secret"));
        assert!(ctx.starts_with("[… earlier steps omitted …]"));
    }

    #[test]
    fn condensing_cuts_long_texts() {
        let entry = json!({"role": "user", "content": [{"type": "tool_result", "content": "ä".repeat(1000)}]});
        assert_eq!(condense([&entry], 10_000, 1), format!("[result] {}…", "ä".repeat(400)));
        assert_eq!(condense([&entry], 10_000, 20), format!("[result] {}", "ä".repeat(1000)));
    }

    #[tokio::test]
    async fn reads_back_what_a_lost_proxy_published() {
        let part = |tokens: u64, text: &str| {
            let usage = Usage { output_tokens: tokens, ..Default::default() };
            json!({"content": base64::engine::general_purpose::STANDARD.encode(render(&usage, &[json!(text)]))})
        };
        let name = |n: &str| json!({"name": n, "sha": n.trim_end_matches(".json")});
        let answers = HashMap::from([
            ("/repos/o/t/contents/d".to_string(), json!([name("02-0001.json"), name("01-0002.json"), name("01-0001.json")])),
            ("/repos/o/t/git/blobs/01-0001".into(), part(1, "a")),
            ("/repos/o/t/git/blobs/01-0002".into(), part(5, "b")),
            ("/repos/o/t/git/blobs/02-0001".into(), part(2, "c")),
        ]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = vec![0; 8192];
                let n = s.read(&mut buf).await.unwrap();
                let path = String::from_utf8_lossy(&buf[..n]).split(' ').nth(1).unwrap().to_owned();
                let (status, body) = answers.get(&path).map_or(("404 Not Found", "{}".into()), |v| ("200 OK", v.to_string()));
                let head = format!("HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                s.write_all(head.as_bytes()).await.unwrap();
            }
        });
        let gh = Gh::at(api, reqwest::Client::builder().no_proxy().build().unwrap(), "t".into());
        assert_eq!(usage(&gh, "o/t", "d", 1).await.unwrap().output_tokens, 5, "the last part of the attempt counts");
        assert_eq!(usage(&gh, "o/t", "d", 3).await.unwrap().output_tokens, 0);
        assert_eq!(usage(&gh, "o/t", "none", 1).await.unwrap().output_tokens, 0);
        assert_eq!(tail(&gh, "o/t", "d", 1_000_000).await.unwrap(), [json!("a"), json!("b"), json!("c")]);
        assert_eq!(tail(&gh, "o/t", "d", 4).await.unwrap(), [json!("b"), json!("c")]);
    }
}

//! The public audit log and budget ledger, stored in the `audit` repository of the org.
//!
//! Layout:
//!
//! ```text
//! jobs/<YYYY>/<MM>/<job_id>/record.md        written BEFORE the job acts: prompt + identities
//! jobs/<YYYY>/<MM>/<job_id>/transcript-N.json the agent transcript, one file and commit per flush
//! jobs/<YYYY>/<MM>/<job_id>/result.md         summary, usage, org actions
//! grants/<grant_id>.md                       written BEFORE a grant is used: beneficiary, identities
//! ledger/<grant_id>.json                      spend per grant (budget enforcement)
//! takedowns/index.json                        repositories under legal hold
//! ```

use anyhow::Result;
use ellmender_core::github::Gh;
use ellmender_core::llm::Usage;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::Config;

pub fn job_dir(job_id: &str, started_at: i64) -> String {
    let t = time::OffsetDateTime::from_unix_timestamp(started_at).unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    format!("jobs/{:04}/{:02}/{job_id}", t.year(), u8::from(t.month()))
}

pub async fn write(gh: &Gh, cfg: &Config, path: &str, content: &str, message: &str) -> Result<String> {
    let repo = cfg.audit_full();
    let sha = gh.read_file(&repo, path).await?.map(|(_, sha)| sha);
    let url = gh.write_file(&repo, path, content, message, sha.as_deref()).await?;
    Ok(if url.is_empty() { format!("https://github.com/{repo}/blob/HEAD/{path}") } else { url })
}

/// Write a file that does not exist yet, without looking for an earlier version first. Commits of
/// concurrent jobs can conflict, so a failure is retried (as an update, in case the first
/// attempt did arrive).
pub async fn write_new(gh: &Gh, cfg: &Config, path: &str, content: &str, message: &str) -> Result<()> {
    let Err(mut last) = gh.write_file(&cfg.audit_full(), path, content, message, None).await else { return Ok(()) };
    for wait in [1, 3] {
        tracing::warn!(path, "audit write failed, retrying: {last:#}");
        tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
        match write(gh, cfg, path, content, message).await {
            Ok(_) => return Ok(()),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// One flushed part of a transcript: the worker's usage so far and the new entries, one per line.
pub fn transcript_file(usage: &Usage, entries: &[Value]) -> String {
    let lines: Vec<String> = entries.iter().map(Value::to_string).collect();
    format!("{{\"usage\":{},\"transcript\":[\n{}\n]}}\n", serde_json::json!(usage), lines.join(",\n"))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Ledger {
    pub grant_id: String,
    pub beneficiary: String,
    pub spent_llm_usd: f64,
    pub compute_seconds: i64,
    pub jobs: Vec<String>,
}

impl Ledger {
    fn path(grant_id: &str) -> String {
        format!("ledger/{grant_id}.json")
    }

    pub async fn load(gh: &Gh, cfg: &Config, grant_id: &str) -> Result<(Ledger, Option<String>)> {
        match gh.read_file(&cfg.audit_full(), &Self::path(grant_id)).await? {
            Some((text, sha)) => Ok((serde_json::from_str(&text)?, Some(sha))),
            None => Ok((Ledger { grant_id: grant_id.into(), ..Default::default() }, None)),
        }
    }

    /// Read-modify-write with GitHub's optimistic concurrency (blob sha); retried on conflict.
    pub async fn update(gh: &Gh, cfg: &Config, grant_id: &str, f: impl Fn(&mut Ledger)) -> Result<Ledger> {
        let mut last_err = None;
        for _ in 0..5 {
            let (mut ledger, sha) = Self::load(gh, cfg, grant_id).await?;
            f(&mut ledger);
            let text = serde_json::to_string_pretty(&ledger)?;
            match gh
                .write_file(&cfg.audit_full(), &Self::path(grant_id), &text, &format!("ledger: {grant_id}"), sha.as_deref())
                .await
            {
                Ok(_) => return Ok(ledger),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.expect("at least one attempt"))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Takedowns {
    pub repos: Vec<TakedownEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TakedownEntry {
    pub repo: String,
    pub request: String,
    pub at: i64,
}

impl Takedowns {
    const PATH: &'static str = "takedowns/index.json";

    pub async fn load(gh: &Gh, cfg: &Config) -> Result<(Takedowns, Option<String>)> {
        match gh.read_file(&cfg.audit_full(), Self::PATH).await? {
            Some((text, sha)) => Ok((serde_json::from_str(&text)?, Some(sha))),
            None => Ok((Takedowns::default(), None)),
        }
    }

    pub fn contains(&self, repo: &str) -> bool {
        self.repos.iter().any(|e| e.repo.eq_ignore_ascii_case(repo))
    }

    pub async fn add(gh: &Gh, cfg: &Config, entries: Vec<TakedownEntry>) -> Result<()> {
        let (mut t, sha) = Self::load(gh, cfg).await?;
        for e in entries {
            if !t.contains(&e.repo) {
                t.repos.push(e);
            }
        }
        gh.write_file(&cfg.audit_full(), Self::PATH, &serde_json::to_string_pretty(&t)?, "takedown index", sha.as_deref())
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transcript_files_are_json_with_one_entry_per_line() {
        let entries = [serde_json::json!({"role": "user", "content": "a\nb"}), serde_json::json!({"role": "assistant", "content": []})];
        let usage = Usage { output_tokens: 7, ..Default::default() };
        let text = transcript_file(&usage, &entries);
        assert_eq!(text.lines().count(), 4);
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["usage"]["output_tokens"], 7);
        assert_eq!(v["transcript"], serde_json::json!(entries));
    }
}

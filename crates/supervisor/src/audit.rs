//! The public audit log and budget ledger, stored in the `audit` repository of the org.
//!
//! Layout:
//!
//! ```text
//! <job>/record.md                             written BEFORE the job acts: prompt + identities
//! <job>/result.md                             summary, usage, org actions
//! grants/<grant_id>.md                       written BEFORE a grant is used: beneficiary, identities
//! ledger/<grant_id>.json                      spend per grant (budget enforcement)
//! takedowns/index.json                        repositories under legal hold
//! ```
//!
//! `<job>` is `jobs/<YYYY>/<MM>/<DD>/<HH>-<MM>Z/<beneficiary>/<repo>/<trigger>` ([`job_dir`]).
//!
//! Transcripts are in a repository of their own, written by the proxy VMs
//! (`ellmender_core::transcript`). Only the supervisor writes here.

use anyhow::{Context, Result};
use ellmender_core::envelope::{ThreadKind, ThreadRef};
use ellmender_core::github::Gh;
use serde::{Deserialize, Serialize};

use crate::config::Config;

/// The folder of a job in the audit log and in the transcripts repository. Every path segment is
/// one field: UTC date and time, who asked, in which repository, and the post that asked. A post
/// can start several jobs (a new grant can point to it again), hence the time.
pub fn job_dir(started_at: i64, beneficiary: &str, repo: &str, thread: &ThreadRef, comment: Option<&str>) -> String {
    let t = time::OffsetDateTime::from_unix_timestamp(started_at).unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    let repo = repo.rsplit('/').next().unwrap_or(repo); // the owner is always the organization
    let kind = match thread.kind {
        ThreadKind::Issue => "issue", // or pull request: they share their numbers
        ThreadKind::Discussion => "discussion",
    };
    let comment = comment.map(|id| format!("-comment-{id}")).unwrap_or_default();
    format!(
        "jobs/{:04}/{:02}/{:02}/{:02}-{:02}Z/{beneficiary}/{repo}/{kind}-{}{comment}",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        thread.number
    )
}

/// Where a file of the audit log is.
fn file_url(cfg: &Config, path: &str) -> String {
    format!("https://github.com/{}/blob/HEAD/{path}", cfg.audit_full())
}

/// Where a job's record is.
pub fn record_url(cfg: &Config, dir: &str) -> String {
    file_url(cfg, &format!("{dir}/record.md"))
}

/// Where a job's result is, once it has ended.
pub fn result_url(cfg: &Config, dir: &str) -> String {
    file_url(cfg, &format!("{dir}/result.md"))
}

/// A link to a grant's record.
pub fn grant_link(cfg: &Config, grant_id: &str) -> String {
    format!("[grant `{}`]({})", &grant_id[..12.min(grant_id.len())], file_url(cfg, &format!("grants/{grant_id}.md")))
}

/// Links to a job's transcript, and to the viewer if there is one.
pub fn transcript_links(cfg: &Config, dir: &str) -> String {
    let files = ellmender_core::transcript::url(&cfg.transcripts_full(), dir);
    match cfg.viewer_job_url(dir) {
        Some(viewer) => format!("[in the viewer]({viewer}) or [as files]({files})"),
        None => format!("[as files]({files})"),
    }
}

/// A link to somebody's GitHub profile.
pub fn person(login: &str) -> String {
    format!("[@{login}](https://github.com/{login})")
}

/// "2026-12-27 20:51 UTC"
pub fn utc(at: i64) -> String {
    let t = time::OffsetDateTime::from_unix_timestamp(at).unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    format!("{} {:02}:{:02} UTC", t.date(), t.hour(), t.minute())
}

/// Publish a job's record, unless that has already happened. `false` if the folder has the record of
/// another job (the same post started one in the same minute), because a record must never be replaced.
pub async fn write_record(gh: &Gh, cfg: &Config, dir: &str, content: &str, job_id: &str) -> Result<bool> {
    let (repo, path) = (cfg.audit_full(), format!("{dir}/record.md"));
    // Without the id of an existing version, GitHub only creates files.
    let Err(e) = gh.write_file(&repo, &path, content, &format!("job {job_id}: record"), None).await else { return Ok(true) };
    match gh.read_file(&repo, &path).await {
        Ok(Some((existing, _))) => Ok(existing.starts_with(&format!("# ellmender job `{job_id}`\n"))),
        _ => Err(e).context("publishing the job's record"),
    }
}

pub async fn write(gh: &Gh, cfg: &Config, path: &str, content: &str, message: &str) -> Result<String> {
    let repo = cfg.audit_full();
    let sha = gh.read_file(&repo, path).await?.map(|(_, sha)| sha);
    let url = gh.write_file(&repo, path, content, message, sha.as_deref()).await?;
    Ok(if url.is_empty() { file_url(cfg, path) } else { url })
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Ledger {
    pub grant_id: String,
    #[serde(alias = "beneficiary", deserialize_with = "ellmender_core::envelope::one_or_many")]
    pub beneficiaries: Vec<String>,
    pub spent_llm_usd: f64,
    /// At on-demand list prices. Jobs from before 2026-12-27 are not in it.
    #[serde(default)]
    pub spent_compute_usd: f64,
    pub compute_seconds: i64,
    pub jobs: Vec<String>,
    /// The folders of the jobs ([`job_dir`]), so that the viewer can link to them. Jobs from before
    /// 2026-12-28 are only in `jobs`.
    #[serde(default)]
    pub job_dirs: Vec<String>,
}

impl Ledger {
    fn path(grant_id: &str) -> String {
        format!("ledger/{grant_id}.json")
    }

    /// Where a grant's ledger is, once it has paid for a job.
    pub fn url(cfg: &Config, grant_id: &str) -> String {
        file_url(cfg, &Self::path(grant_id))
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
    fn job_folders_have_one_field_per_segment() {
        let issue = ThreadRef { kind: ThreadKind::Issue, number: 2 };
        let dir = job_dir(1798158893, "felix-h", "ellmender/hello-world", &issue, None);
        assert_eq!(dir, "jobs/2026/12/25/00-34Z/felix-h/hello-world/issue-2");
        let discussion = ThreadRef { kind: ThreadKind::Discussion, number: 7 };
        let dir = job_dir(1798158893, "alice", "ellmender/x", &discussion, Some("8050"));
        assert_eq!(dir, "jobs/2026/12/25/00-34Z/alice/x/discussion-7-comment-8050");
    }
}

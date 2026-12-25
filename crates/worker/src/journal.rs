//! The part of the transcript that exists only in this VM, and when it has to leave.
//!
//! Invariant: nothing outside the job's VMs changes before the transcript that led to the change
//! is published. Entries collect here and are flushed (one file, one commit in the transcripts
//! repository) right before a tool call with an external effect, before organization actions, and
//! when the job ends. A crash loses only steps that had no external effect, together with their
//! usage.

use anyhow::{Context, Result};
use ellmender_core::llm::Usage;
use ellmender_core::protocol::JobSpec;
use ellmender_core::transcript;
use serde_json::Value;

use crate::supervisor::Supervisor;

/// Flush at this size even without an external effect, to keep files and commits manageable.
const MAX_UNSENT_BYTES: usize = 2_500_000;

pub struct Journal {
    job_id: String,
    repo: String,
    dir: String,
    attempt: u32,
    parts: u32,
    entries: Vec<Value>,
    sent: usize,
    unsent_bytes: usize,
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
            usage: Usage::default(),
        }
    }

    /// Add an entry and return its index.
    pub fn push(&mut self, entry: Value) -> usize {
        self.unsent_bytes += entry.to_string().len();
        self.entries.push(entry);
        self.entries.len() - 1
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_sent(&self, index: usize) -> bool {
        index < self.sent
    }

    pub fn is_large(&self) -> bool {
        self.unsent_bytes > MAX_UNSENT_BYTES
    }

    /// Publish everything not yet published. When this returns `Ok`, it is on GitHub. On an error
    /// the entries stay unsent, and the next flush writes the same file.
    pub async fn flush(&mut self, sup: &Supervisor) -> Result<()> {
        if self.sent == self.entries.len() {
            return Ok(());
        }
        let path = transcript::path(&self.dir, self.attempt, self.parts + 1);
        let content = transcript::render(&self.usage, &self.entries[self.sent..]);
        let gh = sup.transcripts().await?;
        gh.create_file(&self.repo, &path, &content, &format!("job {}: transcript", self.job_id)).await.context("publishing the transcript")?;
        self.parts += 1;
        self.sent = self.entries.len();
        self.unsent_bytes = 0;
        Ok(())
    }
}

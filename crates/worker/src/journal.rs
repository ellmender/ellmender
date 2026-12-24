//! The part of the transcript that exists only in this VM, and when it has to leave.
//!
//! Invariant: nothing outside the VM changes before the transcript that led to the change is
//! published. Entries collect here and are flushed (one report, one commit in the audit
//! repository) right before a tool call with an external effect, with organization actions, and
//! when the job ends or is interrupted. A crash loses only steps that had no external effect,
//! together with their usage.

use ellmender_core::llm::Usage;
use ellmender_core::protocol::{OrgAction, Report, ReportAck, ReportKind};
use serde_json::Value;

use crate::Supervisor;

/// Flush at this size even without an external effect: a larger report would have to be
/// shortened to fit the request limit (`MAX_REPORT_JSON`).
const MAX_UNSENT_BYTES: usize = 2_500_000;

#[derive(Default)]
pub struct Journal {
    entries: Vec<Value>,
    sent: usize,
    unsent_bytes: usize,
    pub usage: Usage,
}

impl Journal {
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

    /// Publish everything not yet published. When this returns `Ok`, it is in the audit
    /// repository. On an error the entries stay unsent.
    pub async fn flush(
        &mut self,
        sup: &Supervisor,
        kind: ReportKind,
        org_actions: Vec<OrgAction>,
        summary: String,
    ) -> anyhow::Result<ReportAck> {
        let transcript = self.entries[self.sent..].to_vec();
        let ack = sup.report(&Report { kind, transcript, usage: self.usage.clone(), org_actions, summary }).await?;
        self.sent = self.entries.len();
        self.unsent_bytes = 0;
        Ok(ack)
    }

    /// Book the usage and fetch fresh credentials without publishing anything (no commit).
    pub async fn renew_credentials(&self, sup: &Supervisor) -> anyhow::Result<ReportAck> {
        sup.report(&Report {
            kind: ReportKind::Progress,
            transcript: vec![],
            usage: self.usage.clone(),
            org_actions: vec![],
            summary: String::new(),
        })
        .await
    }
}

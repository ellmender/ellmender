//! Uploads the transcript while the job runs, for the funder (`ellmender_core::live`).
//!
//! A task of its own does it, so that the job never waits for it. Entries that could not be
//! uploaded are tried again, less and less often.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use ellmender_core::{live, transcript};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use crate::supervisor::Supervisor;

/// At most one upload in this time. Each costs the funder $0.000005.
const EVERY: Duration = Duration::from_secs(5);
const MAX_WAIT: Duration = Duration::from_secs(300);
/// How long the end of the job may be delayed for the last entries.
const FLUSH_TIMEOUT: Duration = Duration::from_secs(15);

enum Item {
    Entry(Value),
    Flush(oneshot::Sender<()>),
}

pub struct Live(mpsc::UnboundedSender<Item>);

impl Live {
    /// Upload to the funder's bucket, in the folder that the job also has in the transcripts repository.
    pub fn start(sup: Arc<Supervisor>, dir: String, attempt: u32) -> Self {
        Self::with(move |part, content| {
            let (sup, name) = (sup.clone(), transcript::path(&dir, attempt, part));
            async move {
                let access = sup.credentials().await?.live.context("no access to the bucket")?;
                live::upload(&sup.http, &access, &name, content).await
            }
        })
    }

    fn with<F, R>(upload: F) -> Self
    where
        F: Fn(u32, String) -> R + Send + 'static,
        R: Future<Output = Result<()>> + Send + 'static,
    {
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(run(rx, upload));
        Self(tx)
    }

    pub fn push(&self, entry: &Value) {
        let _ = self.0.send(Item::Entry(entry.clone()));
    }

    /// Upload what is left now. The VM may be gone soon.
    pub async fn flush(&self) {
        let (tx, done) = oneshot::channel();
        if self.0.send(Item::Flush(tx)).is_ok() && tokio::time::timeout(FLUSH_TIMEOUT, done).await.is_err() {
            tracing::warn!("the end of the live transcript was not uploaded in time");
        }
    }
}

async fn run<F, R>(mut items: mpsc::UnboundedReceiver<Item>, upload: F)
where
    F: Fn(u32, String) -> R,
    R: Future<Output = Result<()>>,
{
    let mut pending: Vec<Value> = Vec::new();
    let (mut part, mut wait, mut next) = (1, EVERY, Instant::now());
    loop {
        let item = tokio::select! {
            biased;
            item = items.recv() => Some(item),
            _ = tokio::time::sleep_until(next), if !pending.is_empty() => None,
        };
        let mut done = None;
        match item {
            Some(Some(Item::Entry(entry))) => {
                pending.push(entry);
                continue;
            }
            Some(Some(Item::Flush(tx))) => done = Some(tx),
            Some(None) => return,
            None => {}
        }
        if !pending.is_empty() {
            match upload(part, live::render(&pending)).await {
                Ok(()) => {
                    pending.clear();
                    part += 1;
                    wait = EVERY;
                }
                Err(e) => {
                    tracing::warn!("live transcript: {e:#}");
                    wait = (wait * 2).min(MAX_WAIT);
                }
            }
            next = Instant::now() + wait;
        }
        if let Some(tx) = done {
            let _ = tx.send(());
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Mutex;

    type Uploads = Arc<Mutex<Vec<(u32, Value)>>>;

    /// Records the uploads; the first `failures` of them fail.
    pub fn recorder(failures: usize) -> (Live, Uploads) {
        let uploads = Uploads::default();
        let (seen, left) = (uploads.clone(), Arc::new(Mutex::new(failures)));
        let live = Live::with(move |part, content| {
            let mut left = left.lock().unwrap();
            let fail = *left > 0;
            *left = left.saturating_sub(1);
            if !fail {
                let content: Value = serde_json::from_str(&content).unwrap();
                seen.lock().unwrap().push((part, content["transcript"].clone()));
            }
            async move { if fail { anyhow::bail!("503") } else { Ok(()) } }
        });
        (live, uploads)
    }

    #[tokio::test(start_paused = true)]
    async fn entries_are_collected_between_uploads() {
        let (live, uploads) = recorder(0);
        live.push(&json!(1));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(*uploads.lock().unwrap(), [(1, json!([1]))], "the first at once");
        live.push(&json!(2));
        tokio::time::sleep(Duration::from_secs(1)).await;
        live.push(&json!(3));
        assert_eq!(uploads.lock().unwrap().len(), 1);
        tokio::time::sleep(EVERY).await;
        assert_eq!(uploads.lock().unwrap()[1..], [(2, json!([2, 3]))]);
        live.push(&json!(4));
        live.flush().await;
        live.flush().await;
        assert_eq!(uploads.lock().unwrap()[2..], [(3, json!([4]))]);
    }

    #[tokio::test(start_paused = true)]
    async fn failed_uploads_are_repeated_under_the_same_name() {
        let (live, uploads) = recorder(2);
        live.push(&json!(1));
        tokio::time::sleep(Duration::from_secs(1)).await;
        live.push(&json!(2));
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(*uploads.lock().unwrap(), [(1, json!([1, 2]))]);
    }
}

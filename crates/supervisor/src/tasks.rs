//! Work that must not happen inside a request: processing a webhook event (GitHub gives us 10
//! seconds), starting at a grant's starting point, and the periodic tick (which also resumes jobs whose
//! proxy VM was lost).
//!
//! * Server mode: tasks run on the tokio runtime (`tokio::spawn`), the tick every minute.
//! * Lambda: the HTTP function invokes the tasks function asynchronously with the task as its
//!   event; EventBridge Scheduler sends `{"kind": "tick"}` every minute.
//! * Cloud Run: the public service enqueues a Cloud Tasks task that POSTs the task to the
//!   private `tasks` service; Cloud Scheduler POSTs `{"kind": "tick"}` there every minute.

use std::sync::Arc;

use anyhow::{ensure, Context, Result};
use ellmender_core::github::parse_starting_point;
use ellmender_core::now_unix;
use serde::{Deserialize, Serialize};

use crate::state::AppState;
use crate::store::Expect;
use crate::webhook::Post;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Task {
    /// A new post in a public thread of the organization.
    Post { post: Post },
    /// A new issue in the legal repository.
    Takedown { post: Post },
    /// Start work at the starting point of a freshly accepted grant.
    StartAt { grant_id: String },
    /// Upload the distributions of a dists run to PyPI or TestPyPI (`publish_pypi`), then report in the thread.
    PublishPypi {
        job_id: String,
        repo: String,
        sha: String,
        #[serde(default)]
        index: ellmender_core::protocol::PypiIndex,
        run_id: u64,
        thread: ellmender_core::github::Thread,
        audit_dir: String,
    },
    /// Publish the package of an npm build run (`publish_npm`), then report in the thread.
    PublishNpm { job_id: String, repo: String, sha: String, run_id: u64, thread: ellmender_core::github::Thread, audit_dir: String },
    /// Every minute: job deadlines and liveness, webhook catch-up when due.
    Tick,
}

/// Most attempts at a task, also set in the queues (deploy/terraform/modules). An attempt fails when
/// something was unreachable, or when the supervisor was stopped in the middle, e.g. by a deploy.
/// So every task must be able to continue what an earlier attempt began. GitHub has no way to
/// post a comment only once, so a second one is possible if a stop comes right after the first.
pub const MAX_ATTEMPTS: u32 = 3;

/// A task as it is queued.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Queued {
    /// The same at every attempt. The tick has none: the next one comes a minute later anyway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(flatten)]
    pub task: Task,
}

/// One attempt at a task.
#[derive(Debug, Clone)]
pub struct Attempt {
    /// The task's id.
    pub task: String,
    /// There will be no other: say what went wrong instead of returning an error.
    pub last: bool,
}

fn random_id() -> String {
    hex::encode(rand::random::<[u8; 16]>())
}

pub enum Dispatcher {
    Local,
    Lambda { function: String },
    CloudTasks { google: Arc<crate::google::Google>, queue: String, url: String, audience: String, service_account: String },
}

pub async fn dispatch(state: &Arc<AppState>, task: Task) -> Result<()> {
    let queued = Queued { id: Some(random_id()), task };
    match &state.dispatcher {
        Dispatcher::Local => {
            let st = state.clone();
            tokio::spawn(async move {
                for _ in 0..MAX_ATTEMPTS {
                    let Err(e) = run_queued(&st, queued.clone(), None).await else { return };
                    tracing::warn!("task failed: {e:#}");
                    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                }
            });
            Ok(())
        }
        Dispatcher::Lambda { function } => {
            let aws = state.aws.as_ref().context("no AWS client")?;
            aws.invoke_async(function, &serde_json::to_value(&queued)?).await
        }
        Dispatcher::CloudTasks { google, queue, url, audience, service_account } => {
            google.create_task(queue, url, audience, service_account, &serde_json::to_value(&queued)?).await
        }
    }
}

/// Run a queued task. `retries` is how often the queue has tried before, if it tells; the
/// store counts too. An error asks the queue for another attempt.
pub async fn run_queued(state: &Arc<AppState>, queued: Queued, retries: Option<u32>) -> Result<()> {
    const PK: &str = "task";
    const DONE: &str = "done";
    let Some(id) = queued.id else {
        return run(state, queued.task, &Attempt { task: random_id(), last: true }).await;
    };
    let before = state.store.get(PK, &id).await?;
    if before.as_ref().is_some_and(|i| i.value == DONE) {
        return Ok(()); // only the answer to the queue was lost
    }
    let started: u32 = before.as_ref().and_then(|i| i.value.parse().ok()).unwrap_or(0);
    let number = started.max(retries.unwrap_or(0)) + 1;
    let expect = before.map_or(Expect::Absent, |i| Expect::Version(i.version));
    let expiry = Some(now_unix() + 86_400);
    ensure!(state.store.put(PK, &id, &number.to_string(), expect, expiry).await?, "another attempt has just started");
    if number > 1 {
        tracing::info!(task = %id, number, "trying a task again");
    }
    run(state, queued.task, &Attempt { task: id.clone(), last: number >= MAX_ATTEMPTS }).await?;
    if let Some(item) = state.store.get(PK, &id).await.ok().flatten() {
        let _ = state.store.put(PK, &id, DONE, Expect::Version(item.version), expiry).await;
    }
    Ok(())
}

async fn run(state: &Arc<AppState>, task: Task, attempt: &Attempt) -> Result<()> {
    match task {
        Task::Post { post } => crate::jobs::on_post(state, &post, attempt).await,
        Task::Takedown { post } => crate::takedown::handle(state, &post).await,
        Task::StartAt { grant_id } => {
            let grant = state.grants().get(&grant_id).await?.context("grant no longer exists")?;
            let url = grant.header.starting_point.clone().context("grant has no starting point")?;
            let sp = parse_starting_point(&url, &state.cfg.org)?;
            crate::jobs::start_at(state, &sp, grant, attempt).await
        }
        Task::PublishPypi { job_id, repo, sha, index, run_id, thread, audit_dir } => {
            crate::org_actions::publish_pypi(state, &job_id, &repo, &sha, index, run_id, &thread, &audit_dir, attempt).await
        }
        Task::PublishNpm { job_id, repo, sha, run_id, thread, audit_dir } => {
            crate::org_actions::publish_npm(state, &job_id, &repo, &sha, run_id, &thread, &audit_dir, attempt).await
        }
        Task::Tick => {
            crate::jobs::tick(state).await?;
            crate::catchup::run_if_due(state).await
        }
    }
}

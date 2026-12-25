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

use anyhow::{Context, Result};
use ellmender_core::github::parse_starting_point;
use serde::{Deserialize, Serialize};

use crate::state::AppState;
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

pub enum Dispatcher {
    Local,
    Lambda { function: String },
    CloudTasks { google: Arc<crate::google::Google>, queue: String, url: String, audience: String, service_account: String },
}

pub async fn dispatch(state: &Arc<AppState>, task: Task) -> Result<()> {
    match &state.dispatcher {
        Dispatcher::Local => {
            let st = state.clone();
            tokio::spawn(async move { run_logged(&st, task).await });
            Ok(())
        }
        Dispatcher::Lambda { function } => {
            let aws = state.aws.as_ref().context("no AWS client")?;
            aws.invoke_async(function, &serde_json::to_value(&task)?).await
        }
        Dispatcher::CloudTasks { google, queue, url, audience, service_account } => {
            google.create_task(queue, url, audience, service_account, &serde_json::to_value(&task)?).await
        }
    }
}

pub async fn run_logged(state: &Arc<AppState>, task: Task) {
    let name = match &task {
        Task::Post { .. } => "post",
        Task::Takedown { .. } => "takedown",
        Task::StartAt { .. } => "start_at",
        Task::PublishPypi { .. } => "publish_pypi",
        Task::PublishNpm { .. } => "publish_npm",
        Task::Tick => "tick",
    };
    if let Err(e) = run(state, task).await {
        tracing::warn!(task = name, "task failed: {e:#}");
    }
}

pub async fn run(state: &Arc<AppState>, task: Task) -> Result<()> {
    match task {
        Task::Post { post } => crate::jobs::on_post(state, &post).await,
        Task::Takedown { post } => crate::takedown::handle(state, &post).await,
        Task::StartAt { grant_id } => {
            let grant = state.grants().get(&grant_id).await?.context("grant no longer exists")?;
            let url = grant.header.starting_point.clone().context("grant has no starting point")?;
            let sp = parse_starting_point(&url, &state.cfg.org)?;
            crate::jobs::start_at(state, &sp, grant).await
        }
        Task::PublishPypi { job_id, repo, sha, index, run_id, thread, audit_dir } => {
            crate::org_actions::publish_pypi(state, &job_id, &repo, &sha, index, run_id, &thread, &audit_dir).await
        }
        Task::PublishNpm { job_id, repo, sha, run_id, thread, audit_dir } => {
            crate::org_actions::publish_npm(state, &job_id, &repo, &sha, run_id, &thread, &audit_dir).await
        }
        Task::Tick => {
            crate::jobs::tick(state).await?;
            crate::catchup::run_if_due(state).await
        }
    }
}

//! GitHub webhook intake. The ellmender only ever becomes active because of these events.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use ellmender_core::envelope::{ThreadKind, ThreadRef};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::state::AppState;
use crate::store::Expect;
use crate::tasks::{dispatch, Task};

/// A new post in a public thread of the organization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Post {
    pub repo: String,
    pub repo_is_public: bool,
    pub thread: ThreadRef,
    pub author: String,
    pub author_is_bot: bool,
    pub body: String,
    /// `true` for the opening post of an issue / discussion.
    pub opening: bool,
    /// Numeric id of the comment (`None` for an opening post).
    pub comment_id: Option<String>,
}

pub fn parse(event: &str, v: &Value) -> Option<Post> {
    let action = v["action"].as_str()?;
    let repo = v["repository"]["full_name"].as_str()?.to_string();
    let repo_is_public = v["repository"]["private"] == Value::Bool(false);
    let (thread_obj, kind, post, opening) = match (event, action) {
        ("issue_comment", "created") => (&v["issue"], ThreadKind::Issue, &v["comment"], false),
        ("issues", "opened") => (&v["issue"], ThreadKind::Issue, &v["issue"], true),
        ("discussion", "created") => (&v["discussion"], ThreadKind::Discussion, &v["discussion"], true),
        ("discussion_comment", "created") => (&v["discussion"], ThreadKind::Discussion, &v["comment"], false),
        _ => return None,
    };
    Some(Post {
        repo,
        repo_is_public,
        thread: ThreadRef { kind, number: thread_obj["number"].as_u64()? },
        author: post["user"]["login"].as_str()?.to_string(),
        author_is_bot: post["user"]["type"] == "Bot",
        body: post["body"].as_str().unwrap_or_default().to_string(),
        opening,
        comment_id: if opening { None } else { post["id"].as_u64().map(|i| i.to_string()) },
    })
}

/// How long delivery ids are remembered (GitHub keeps deliveries for 3 days).
const DELIVERY_TTL_SECS: i64 = 4 * 86_400;

pub async fn handle(State(state): State<Arc<AppState>>, headers: HeaderMap, body: Bytes) -> StatusCode {
    let sig = headers.get("x-hub-signature-256").and_then(|v| v.to_str().ok()).unwrap_or_default();
    if !ellmender_core::github::verify_webhook(&state.webhook_secret, &body, sig) {
        return StatusCode::UNAUTHORIZED;
    }
    let event = headers.get("x-github-event").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    let Ok(v) = serde_json::from_slice::<Value>(&body) else { return StatusCode::BAD_REQUEST };
    let Some(post) = parse(&event, &v) else { return StatusCode::NO_CONTENT };
    if post.author_is_bot || post.author.eq_ignore_ascii_case(&state.cfg.bot_login) {
        return StatusCode::NO_CONTENT;
    }
    let (owner, name) = post.repo.split_once('/').unwrap_or_default();
    if !owner.eq_ignore_ascii_case(&state.cfg.org) {
        return StatusCode::NO_CONTENT;
    }
    let task = if name.eq_ignore_ascii_case(&state.cfg.legal_repo) {
        if !post.opening {
            return StatusCode::NO_CONTENT;
        }
        Task::Takedown { post }
    } else if !post.repo_is_public {
        return StatusCode::NO_CONTENT; // proposals must be public; private repos are ignored entirely
    } else {
        Task::Post { post }
    };
    // Redeliveries (ours from the catch-up, or GitHub's) carry the original delivery guid.
    if let Some(guid) = headers.get("x-github-delivery").and_then(|v| v.to_str().ok()) {
        match state.store.put("delivery", guid, "1", Expect::Absent, Some(ellmender_core::now_unix() + DELIVERY_TTL_SECS)).await {
            Ok(true) => {}
            Ok(false) => return StatusCode::OK,
            Err(e) => {
                tracing::warn!("delivery dedupe: {e:#}");
                return StatusCode::SERVICE_UNAVAILABLE; // GitHub records the failure; the catch-up redelivers
            }
        }
    }
    match dispatch(&state, task).await {
        Ok(()) => StatusCode::ACCEPTED,
        Err(e) => {
            tracing::warn!("dispatching webhook event: {e:#}");
            if let Some(guid) = headers.get("x-github-delivery").and_then(|v| v.to_str().ok()) {
                let _ = state.store.delete("delivery", guid).await;
            }
            StatusCode::SERVICE_UNAVAILABLE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_issue_comment() {
        let v = serde_json::json!({
            "action": "created",
            "repository": {"full_name": "ellmender/proposals", "private": false},
            "issue": {"number": 4},
            "comment": {"id": 77, "body": "hi", "user": {"login": "alice", "type": "User"}},
        });
        let p = parse("issue_comment", &v).unwrap();
        assert_eq!(p.thread, ThreadRef { kind: ThreadKind::Issue, number: 4 });
        assert!(p.repo_is_public && !p.opening && !p.author_is_bot);
        assert_eq!(p.comment_id.as_deref(), Some("77"));
        assert!(parse("issue_comment", &serde_json::json!({"action": "edited"})).is_none());
    }
}

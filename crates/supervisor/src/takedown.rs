//! Legal / takedown requests.
//!
//! Handled deterministically and without any LLM involvement (nobody has to fund a takedown,
//! and no model can talk itself out of one). Any new issue in the legal repository that names
//! repositories of the organization puts them under legal hold: the configured action is applied
//! immediately, workers lose access to them, and the operator is notified for review and for
//! counter-notices.

use anyhow::Result;
use ellmender_core::envelope::ThreadKind;
use serde_json::json;

use crate::audit::{TakedownEntry, Takedowns};
use crate::config::TakedownAction;
use crate::state::AppState;
use crate::webhook::Post;

pub fn referenced_repos(org: &str, text: &str, reserved: &[String]) -> Vec<String> {
    let re = regex::Regex::new(&format!(r"(?i)(?:github\.com/)?\b({}/[A-Za-z0-9._-]+)", regex::escape(org))).expect("regex");
    let mut out: Vec<String> = Vec::new();
    for cap in re.captures_iter(text) {
        let full = cap[1].trim_end_matches(['.', ',', ')']).trim_end_matches(".git").to_string();
        let name = full.split('/').nth(1).unwrap_or_default();
        if name.is_empty() || reserved.iter().any(|r| r.eq_ignore_ascii_case(name)) {
            continue;
        }
        if !out.iter().any(|o| o.eq_ignore_ascii_case(&full)) {
            out.push(full);
        }
    }
    out
}

pub async fn handle(state: &AppState, post: &Post) -> Result<()> {
    if post.thread.kind != ThreadKind::Issue {
        return Ok(());
    }
    let cfg = &state.cfg;
    let gh = state.gh().await?;
    let thread = gh.thread(&post.repo, &post.thread).await?;
    let text = format!("{}\n{}", thread.title, thread.body);
    let repos = referenced_repos(&cfg.org, &text, &cfg.reserved_repos());

    let mut applied = Vec::new();
    for full in &repos {
        if gh.repo(full).await.is_err() {
            continue;
        }
        let r = match cfg.takedown_action {
            TakedownAction::MakePrivate => gh.patch_repo(full, json!({"private": true})).await.map(|_| "made private"),
            TakedownAction::Archive => gh.patch_repo(full, json!({"archived": true})).await.map(|_| "archived"),
            TakedownAction::NotifyOperator => Ok("left unchanged pending operator review"),
        };
        match r {
            Ok(what) => applied.push(format!("- `{full}`: {what}, and put under legal hold (no further ellmender activity)")),
            Err(e) => applied.push(format!("- `{full}`: could not apply the takedown automatically ({e:#}); the operator will handle it")),
        }
    }
    let entries: Vec<TakedownEntry> = repos
        .iter()
        .map(|r| TakedownEntry { repo: r.clone(), request: thread.url.clone(), at: ellmender_core::now_unix() })
        .collect();
    if !entries.is_empty() {
        Takedowns::add(&gh, cfg, entries).await?;
    }

    let body = if applied.is_empty() {
        format!(
            "Thank you for your request. I could not find a repository of the `{}` organization in it. \
             Please name the affected repositories (e.g. `{}/<name>`). @{} has been notified.",
            cfg.org, cfg.org, cfg.operator_login
        )
    } else {
        format!(
            "Thank you. Your request has been received and acted upon immediately:\n\n{}\n\n\
             The operator (@{}) has been notified and will review the request. Counter-notices can be filed as \
             a new issue in this repository.",
            applied.join("\n"),
            cfg.operator_login
        )
    };
    gh.comment(&thread, &body).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_repos() {
        let reserved = vec!["audit".to_string(), "legal".to_string()];
        let text = "Please remove https://github.com/ellmender/foo-fork and ellmender/bar. Not ellmender/audit, nor other/baz.";
        assert_eq!(referenced_repos("ellmender", text, &reserved), vec!["ellmender/foo-fork", "ellmender/bar"]);
    }
}

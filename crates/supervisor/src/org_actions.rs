//! Organization-level actions requested by the worker, executed after hard policy checks.

use anyhow::{bail, ensure, Context, Result};
use ellmender_core::github::Gh;
use ellmender_core::policy::is_free_license;
use ellmender_core::protocol::OrgAction;
use serde_json::json;

use crate::audit::Takedowns;
use crate::state::{AppState, Job};

fn valid_repo_name(name: &str) -> bool {
    let re = regex::Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$").expect("static regex");
    re.is_match(name) && !name.ends_with(".git") && name != "." && name != ".."
}

fn valid_full_name(full: &str) -> bool {
    matches!(full.split_once('/'), Some((o, n)) if valid_repo_name(o) && valid_repo_name(n))
}

pub async fn execute(state: &AppState, gh: &Gh, job: &Job, action: &OrgAction) -> Result<String> {
    let cfg = &state.cfg;
    let reserved = cfg.reserved_repos();
    let (takedowns, _) = Takedowns::load(gh, cfg).await?;
    let detail = match action {
        OrgAction::Fork { upstream, name, rationale } => {
            ensure!(valid_full_name(upstream), "invalid upstream repository name");
            let up = gh.repo(upstream).await.context("upstream repository not found")?;
            ensure!(up["private"] == false, "upstream is not public");
            let spdx = gh.license_spdx(upstream).await?.context("upstream has no detectable license")?;
            ensure!(is_free_license(&spdx), "upstream license {spdx} is not on the free-software allow-list");
            let target = name.clone().unwrap_or_else(|| up["name"].as_str().unwrap_or_default().to_string());
            ensure!(valid_repo_name(&target), "invalid fork name");
            ensure!(!reserved.iter().any(|r| r.eq_ignore_ascii_case(&target)), "name is reserved");
            let full = format!("{}/{target}", cfg.org);
            ensure!(!takedowns.contains(&full), "that name is under legal hold");
            if gh.repo(&full).await.is_ok() {
                bail!("{full} already exists");
            }
            let fork = gh.fork_into(upstream, &cfg.org).await?;
            let created = fork["full_name"].as_str().unwrap_or_default().to_string();
            if !created.eq_ignore_ascii_case(&full) && !created.is_empty() {
                // GitHub forks keep the upstream name; rename to the requested one.
                // Fork creation is asynchronous; a short wait avoids racing it.
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                gh.patch_repo(&created, json!({"name": target})).await?;
            }
            gh.patch_repo(&full, json!({"has_issues": true, "has_discussions": true})).await.ok();
            format!("forked {upstream} ({spdx}) to {full}. Rationale: {rationale}")
        }
        OrgAction::CreateRepo { name, description, license_spdx, rationale } => {
            ensure!(valid_repo_name(name), "invalid repository name");
            ensure!(!reserved.iter().any(|r| r.eq_ignore_ascii_case(name)), "name is reserved");
            ensure!(is_free_license(license_spdx), "license {license_spdx} is not on the free-software allow-list");
            let full = format!("{}/{name}", cfg.org);
            ensure!(!takedowns.contains(&full), "that name is under legal hold");
            gh.create_repo(&cfg.org, name, description).await?;
            format!("created {full}; the worker must add the {license_spdx} LICENSE file. Rationale: {rationale}")
        }
        OrgAction::Archive { repo, rationale } => {
            let name = repo.strip_prefix(&format!("{}/", cfg.org)).unwrap_or(repo);
            ensure!(valid_repo_name(name), "invalid repository name");
            ensure!(!reserved.iter().any(|r| r.eq_ignore_ascii_case(name)), "reserved repositories cannot be archived");
            let full = format!("{}/{name}", cfg.org);
            gh.patch_repo(&full, json!({"archived": true})).await?;
            format!("archived {full}. Rationale: {rationale}")
        }
    };
    tracing::info!(job = %job.id, "org action: {detail}");
    Ok(detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(valid_full_name("rust-lang/rust"));
        assert!(!valid_full_name("../etc"));
        assert!(!valid_full_name("a/b/c"));
        assert!(!valid_repo_name(".."));
        assert!(!valid_repo_name("x.git"));
    }
}

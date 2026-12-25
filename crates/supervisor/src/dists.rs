//! Builds in the reserved dists repository, for the package registries (`pypi.rs`, `npm.rs`).
//!
//! Building a package runs its project's code, so it happens in fixed workflows there: never in
//! the supervisor, and never in the source repository whose releases workers boot. The supervisor
//! starts a workflow with a `repository_dispatch` event, finds the run again by its title, and
//! downloads the run's artifacts.

use std::io::Read;

use anyhow::{ensure, Context, Result};
use ellmender_core::github::Gh;
use serde_json::{json, Value};

/// A build workflow in the dists repository (`deploy/terraform/github/files/`).
pub struct Workflow {
    /// File name below `.github/workflows/`.
    pub file: &'static str,
    /// The `repository_dispatch` event type that starts it.
    event: &'static str,
    /// First word of its run titles (`run-name`).
    title: &'static str,
    /// The organization action that starts it.
    action: &'static str,
}

pub const PYTHON: Workflow = Workflow { file: "dists.yml", event: "build", title: "dists", action: "build_python_dists" };
pub const NPM: Workflow = Workflow { file: "npm.yml", event: "build_npm", title: "npm", action: "build_npm_package" };

pub fn default_repo() -> String { "dists".into() }

impl Workflow {
    /// The title the workflow gives a run (`run-name`), which binds a run to its inputs.
    pub fn run_title(&self, repo: &str, sha: &str) -> String {
        format!("{} {repo}@{sha}", self.title)
    }

    /// Ask the dists repository to build `repo` at `sha`.
    pub async fn dispatch(&self, gh: &Gh, org: &str, dists_repo: &str, repo: &str, sha: &str) -> Result<()> {
        gh.api(
            reqwest::Method::POST,
            &format!("/repos/{org}/{dists_repo}/dispatches"),
            Some(&json!({"event_type": self.event, "client_payload": {"repo": repo, "sha": sha}})),
        )
        .await?;
        Ok(())
    }

    /// The newest successful run of this workflow for `repo` at `sha`.
    pub async fn find_run(&self, gh: &Gh, org: &str, dists_repo: &str, repo: &str, sha: &str) -> Result<Value> {
        let dists = format!("{org}/{dists_repo}");
        let default_branch = gh.repo(&dists).await?["default_branch"].as_str().unwrap_or("main").to_string();
        let runs = gh
            .get(&format!("/repos/{dists}/actions/workflows/{}/runs?event=repository_dispatch&status=success&per_page=100", self.file))
            .await?;
        let title = self.run_title(repo, sha);
        let path = format!(".github/workflows/{}", self.file);
        runs["workflow_runs"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|r| {
                r["display_title"] == title.as_str()
                    && r["path"] == path.as_str()
                    && r["head_branch"] == default_branch.as_str()
                    && r["conclusion"] == "success"
            })
            .cloned()
            .with_context(|| format!("no successful build of {org}/{repo}@{sha} in {dists}; request {} first and wait for its run", self.action))
    }
}

/// The ids and names of a run's unexpired artifacts whose name starts with `prefix`.
pub async fn artifacts(gh: &Gh, org: &str, dists_repo: &str, run_id: u64, prefix: &str, max_size: u64) -> Result<Vec<(u64, String)>> {
    let list = gh.get(&format!("/repos/{org}/{dists_repo}/actions/runs/{run_id}/artifacts?per_page=100")).await?;
    let mut out = Vec::new();
    for a in list["artifacts"].as_array().into_iter().flatten() {
        let name = a["name"].as_str().unwrap_or_default();
        if !name.starts_with(prefix) || a["expired"] == true {
            continue;
        }
        ensure!(a["size_in_bytes"].as_u64().unwrap_or(u64::MAX) <= max_size, "artifact {name} is larger than {max_size} bytes");
        out.push((a["id"].as_u64().context("artifact id")?, name.to_string()));
    }
    Ok(out)
}

/// Download an artifact and unpack it in memory: its files and their names.
pub async fn download(gh: &Gh, org: &str, dists_repo: &str, artifact: &(u64, String), max_size: u64, max_file: u64) -> Result<Vec<(String, Vec<u8>)>> {
    let (id, name) = artifact;
    let zip_bytes = gh.download(&format!("/repos/{org}/{dists_repo}/actions/artifacts/{id}/zip"), max_size).await?;
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes)).with_context(|| format!("artifact {name}"))?;
    let mut out = Vec::new();
    for i in 0..zip.len() {
        let entry = zip.by_index(i)?;
        if entry.is_dir() {
            continue;
        }
        let filename = entry.name().to_string();
        let bytes = read_limited(entry, max_file, &filename)?;
        out.push((filename, bytes));
    }
    Ok(out)
}

pub fn read_limited(r: impl Read, limit: u64, what: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    r.take(limit + 1).read_to_end(&mut out)?;
    ensure!(out.len() as u64 <= limit, "{what} is larger than {limit} bytes");
    Ok(out)
}

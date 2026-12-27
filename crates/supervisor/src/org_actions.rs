//! Organization-level actions requested by the worker, executed after hard policy checks.

use anyhow::{bail, ensure, Context, Result};
use ellmender_core::github::Gh;
use ellmender_core::policy::is_free_license;
use ellmender_core::protocol::{OrgAction, PypiIndex};
use serde_json::json;

use std::sync::Arc;

use ellmender_core::github::Thread;

use crate::audit::Takedowns;
use crate::dists;
use crate::state::{AppState, Job};
use crate::tasks::Attempt;

fn valid_repo_name(name: &str) -> bool {
    let re = regex::Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$").expect("static regex");
    re.is_match(name) && !name.ends_with(".git") && name != "." && name != ".."
}

fn valid_full_name(full: &str) -> bool {
    matches!(full.split_once('/'), Some((o, n)) if valid_repo_name(o) && valid_repo_name(n))
}

/// A repository of the organization that this job may write to (so: public, not reserved, not
/// under legal hold), by name.
fn job_repo(state: &AppState, job: &Job, repo: &str) -> Result<String> {
    let name = repo.strip_prefix(&format!("{}/", state.cfg.org)).unwrap_or(repo);
    ensure!(valid_repo_name(name), "invalid repository name");
    let name = job
        .github_repos
        .iter()
        .find(|r| r.eq_ignore_ascii_case(name))
        .with_context(|| format!("{}/{name} is not a repository this job may work on", state.cfg.org))?;
    Ok(name.clone())
}

pub async fn execute(state: &Arc<AppState>, gh: &Gh, job: &Job, action: &OrgAction) -> Result<String> {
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
            let fork = gh.fork_into(upstream, &cfg.org, &target).await?;
            ensure_fork_name(&fork, upstream, &full)?;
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
        OrgAction::BuildPythonDists { repo, git_ref, rationale } => {
            let pypi = cfg.pypi.as_ref().context("this ellmender does not publish to PyPI")?;
            let name = job_repo(state, job, repo)?;
            let full = format!("{}/{name}", cfg.org);
            let sha = resolve_ref(gh, &full, git_ref).await?;
            dists::PYTHON.dispatch(gh, &cfg.org, &pypi.dists_repo, &name, &sha).await?;
            format!(
                "started building the Python distributions of {full}@{sha} in {org}/{dists}: follow the run titled \"{title}\" at \
                 https://github.com/{org}/{dists}/actions/workflows/dists.yml (GET /repos/{org}/{dists}/actions/runs). \
                 When it has succeeded, request publish_pypi with repo {name}, sha {sha} and an index ({indexes}); they publish as project {project}. \
                 Rationale: {rationale}",
                org = cfg.org,
                dists = pypi.dists_repo,
                title = dists::PYTHON.run_title(&name, &sha),
                indexes = available_indexes(state),
                project = pypi.project_for_repo(&name),
            )
        }
        OrgAction::PublishPypi { repo, sha, index, rationale } => {
            let pypi = cfg.pypi.as_ref().context("this ellmender does not publish to PyPI")?;
            ensure!(
                state.pypi_token(*index).is_some(),
                "this ellmender does not publish to {} (available indexes: {})",
                index.display_name(),
                available_indexes(state)
            );
            let name = job_repo(state, job, repo)?;
            ensure!(valid_sha(sha), "sha must be a full commit id (40 lower-case hex digits)");
            let run = dists::PYTHON.find_run(gh, &cfg.org, &pypi.dists_repo, &name, sha).await?;
            let run_id = run["id"].as_u64().context("run id")?;
            crate::tasks::dispatch(
                state,
                crate::tasks::Task::PublishPypi {
                    job_id: job.id.clone(),
                    repo: name.clone(),
                    sha: sha.clone(),
                    index: *index,
                    run_id,
                    thread: thread_ref(job),
                    audit_dir: job.audit_dir.clone(),
                },
            )
            .await?;
            let project = pypi.project_for_repo(&name);
            format!(
                "publishing the distributions of {}/{name}@{sha} (run {}) to {} as {project}. The supervisor checks and uploads \
                 them in the background and reports the outcome in the proposal thread; the files appear at {}. Rationale: {rationale}",
                cfg.org,
                run["html_url"].as_str().unwrap_or_default(),
                index.display_name(),
                index.project_url(&project),
            )
        }
        OrgAction::BuildNpmPackage { repo, git_ref, rationale } => {
            let npm = cfg.npm.as_ref().context("this ellmender does not publish to npm")?;
            let name = job_repo(state, job, repo)?;
            let full = format!("{}/{name}", cfg.org);
            let sha = resolve_ref(gh, &full, git_ref).await?;
            dists::NPM.dispatch(gh, &cfg.org, &npm.dists_repo, &name, &sha).await?;
            format!(
                "started building the npm package of {full}@{sha} in {org}/{dists}: follow the run titled \"{title}\" at \
                 https://github.com/{org}/{dists}/actions/workflows/{workflow} (GET /repos/{org}/{dists}/actions/runs). \
                 When it has succeeded, request publish_npm with repo {name} and sha {sha}; it is published as {package}. \
                 Rationale: {rationale}",
                org = cfg.org,
                dists = npm.dists_repo,
                title = dists::NPM.run_title(&name, &sha),
                workflow = dists::NPM.file,
                package = npm.package_for_repo(&name),
            )
        }
        OrgAction::PublishNpm { repo, sha, rationale } => {
            let npm = cfg.npm.as_ref().context("this ellmender does not publish to npm")?;
            ensure!(state.npm_token.is_some(), "the npm token is not configured");
            let name = job_repo(state, job, repo)?;
            ensure!(valid_sha(sha), "sha must be a full commit id (40 lower-case hex digits)");
            let run = dists::NPM.find_run(gh, &cfg.org, &npm.dists_repo, &name, sha).await?;
            crate::tasks::dispatch(
                state,
                crate::tasks::Task::PublishNpm {
                    job_id: job.id.clone(),
                    repo: name.clone(),
                    sha: sha.clone(),
                    run_id: run["id"].as_u64().context("run id")?,
                    thread: thread_ref(job),
                    audit_dir: job.audit_dir.clone(),
                },
            )
            .await?;
            let package = npm.package_for_repo(&name);
            format!(
                "publishing the npm package of {}/{name}@{sha} (run {}) as {package}. The supervisor checks and publishes it in \
                 the background and reports the outcome in the proposal thread; it appears at {}. Rationale: {rationale}",
                cfg.org,
                run["html_url"].as_str().unwrap_or_default(),
                crate::npm::package_url(&package),
            )
        }
    };
    tracing::info!(job = %job.id, "org action: {detail}");
    Ok(detail)
}

/// Refuse a fork that has another name than the requested one: it is one that the organization
/// already had, and people depend on its name, so it must not be renamed.
fn ensure_fork_name(fork: &serde_json::Value, upstream: &str, full: &str) -> Result<()> {
    let got = fork["full_name"].as_str().context("GitHub did not name the fork")?;
    ensure!(
        got.eq_ignore_ascii_case(full),
        "GitHub returned {got} instead of creating {full}: the organization probably has a fork of {upstream} already. Nothing was renamed"
    );
    Ok(())
}

/// The commit that a branch, tag or commit id of a repository names.
async fn resolve_ref(gh: &Gh, full: &str, git_ref: &str) -> Result<String> {
    ensure!(!git_ref.is_empty() && !git_ref.contains(['?', '#', ' ']) && !git_ref.contains(".."), "invalid ref");
    let commit = gh.get(&format!("/repos/{full}/commits/{git_ref}")).await.context("ref not found")?;
    Ok(commit["sha"].as_str().filter(|s| valid_sha(s)).context("commit sha")?.to_string())
}

/// The job's thread without its contents, for a task that only comments there.
fn thread_ref(job: &Job) -> Thread {
    let mut thread = job.thread.clone();
    thread.comments.clear();
    thread.body.clear();
    thread
}

fn valid_sha(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The Python package indexes with a token, for messages to the worker.
fn available_indexes(state: &AppState) -> String {
    let ids: Vec<_> = [PypiIndex::Pypi, PypiIndex::Testpypi].into_iter().filter(|i| state.pypi_token(*i).is_some()).map(PypiIndex::id).collect();
    if ids.is_empty() { "none".into() } else { ids.join(", ") }
}

/// The `publish_pypi` task (repeatable: the indexes accept an identical file again): collect and check the run's distributions, upload them, record the
/// outcome in the audit log and report it in the proposal thread.
#[allow(clippy::too_many_arguments)]
pub async fn publish_pypi(
    state: &Arc<AppState>,
    job_id: &str,
    repo: &str,
    sha: &str,
    index: PypiIndex,
    run_id: u64,
    thread: &Thread,
    audit_dir: &str,
    attempt: &Attempt,
) -> Result<()> {
    let cfg = &state.cfg;
    let pypi = cfg.pypi.as_ref().context("this ellmender does not publish to PyPI")?;
    let index_name = index.display_name();
    let token = state.pypi_token(index).with_context(|| format!("the {index_name} token is not configured"))?;
    let gh = state.gh().await?;
    let project = pypi.project_for_repo(repo);
    let run_url = format!("https://github.com/{}/{}/actions/runs/{run_id}", cfg.org, pypi.dists_repo);
    let mut uploaded = Vec::new();
    let outcome: Result<String> = async {
        let dists = crate::pypi::collect(&gh, &cfg.org, pypi, run_id, &project).await?;
        let version = dists[0].version.clone();
        for d in &dists {
            crate::pypi::upload(&state.http, index, token, d).await?;
            uploaded.push(d.filename.clone());
        }
        Ok(version)
    }
    .await;
    if let (Err(e), false) = (&outcome, attempt.last) {
        bail!("publishing to {index_name}: {e:#}"); // what has been uploaded can be uploaded again
    }
    let files: String = uploaded.iter().map(|f| format!("- `{f}`\n")).collect();
    let (status, line) = match &outcome {
        Ok(version) => (
            "published".to_string(),
            format!("Published [{project} {version}]({}{version}/) on {index_name} from {}/{repo}@{sha} ([build]({run_url})).", index.project_url(&project), cfg.org),
        ),
        Err(e) => (
            format!("failed: {e:#}"),
            format!("Publishing {}/{repo}@{sha} ([build]({run_url})) to {index_name} as `{project}` failed after {} uploaded files: {e:#}", cfg.org, uploaded.len()),
        ),
    };
    let record = format!(
        "# {index_name} publication of `{project}`\n\n- job: [`{job_id}`]({})\n- source: https://github.com/{}/{repo}/commit/{sha}\n- build: {run_url}\n\
         - index: {}\n- outcome: {status}\n\n## Uploaded files\n\n{files}",
        crate::audit::record_url(cfg, audit_dir),
        cfg.org,
        index.upload_url(),
    );
    let url = crate::audit::write(&gh, cfg, &format!("{audit_dir}/{}-{run_id}.md", index.id()), &record, &format!("job {job_id}: {index_name} {project}")).await?;
    gh.comment(thread, &format!("{line} ([audit record]({url}))")).await?;
    tracing::info!(job = %job_id, "{index_name}: {status}");
    Ok(())
}

/// The `publish_npm` task: check the run's package, publish it, record the outcome in the audit
/// log and report it in the proposal thread.
#[allow(clippy::too_many_arguments)]
pub async fn publish_npm(
    state: &Arc<AppState>,
    job_id: &str,
    repo: &str,
    sha: &str,
    run_id: u64,
    thread: &Thread,
    audit_dir: &str,
    attempt: &Attempt,
) -> Result<()> {
    let cfg = &state.cfg;
    let npm = cfg.npm.as_ref().context("this ellmender does not publish to npm")?;
    let token = state.npm_token.as_deref().context("the npm token is not configured")?;
    let gh = state.gh().await?;
    let name = npm.package_for_repo(repo);
    let run_url = format!("https://github.com/{}/{}/actions/runs/{run_id}", cfg.org, npm.dists_repo);
    let outcome: Result<(String, String)> = async {
        let package = crate::npm::collect(&gh, &cfg.org, npm, run_id, &name).await?;
        let tag = crate::npm::publish(&state.http, crate::npm::REGISTRY, token, &package, Some(sha)).await?;
        Ok((package.version.to_string(), tag))
    }
    .await;
    if let (Err(e), false) = (&outcome, attempt.last) {
        bail!("publishing to npm: {e:#}"); // what has been uploaded can be uploaded again
    }
    let (status, line) = match &outcome {
        Ok((version, tag)) => (
            format!("published {version} with the tag `{tag}`"),
            format!(
                "Published [{name} {version}]({}/v/{version}) (tag `{tag}`) from {}/{repo}@{sha} ([build]({run_url})).",
                crate::npm::package_url(&name),
                cfg.org
            ),
        ),
        Err(e) => (
            format!("failed: {e:#}"),
            format!("Publishing {}/{repo}@{sha} ([build]({run_url})) to npm as `{name}` failed: {e:#}", cfg.org),
        ),
    };
    let record = format!(
        "# npm publication of `{name}`\n\n- job: [`{job_id}`]({})\n- source: https://github.com/{}/{repo}/commit/{sha}\n- build: {run_url}\n\
         - registry: {}\n- outcome: {status}\n",
        crate::audit::record_url(cfg, audit_dir),
        cfg.org,
        crate::npm::REGISTRY,
    );
    let url = crate::audit::write(&gh, cfg, &format!("{audit_dir}/npm-{run_id}.md"), &record, &format!("job {job_id}: npm {name}")).await?;
    gh.comment(thread, &format!("{line} ([audit record]({url}))")).await?;
    tracing::info!(job = %job_id, "npm: {status}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_existing_fork_is_not_taken_for_the_new_one() {
        let check = |fork| ensure_fork_name(&fork, "torvalds/linux", "ellmender/linux-alice");
        assert!(check(json!({"full_name": "Ellmender/linux-alice"})).is_ok());
        let e = check(json!({"full_name": "ellmender/linux"})).unwrap_err().to_string();
        assert!(e.contains("ellmender/linux instead of"), "{e}");
        assert!(check(json!({})).is_err());
    }

    #[test]
    fn names() {
        assert!(valid_full_name("rust-lang/rust"));
        assert!(!valid_full_name("../etc"));
        assert!(!valid_full_name("a/b/c"));
        assert!(!valid_repo_name(".."));
        assert!(!valid_repo_name("x.git"));
        assert!(valid_sha("0577f26eb59eccabf9a43f1aaf2c693048943532"));
        assert!(!valid_sha("0577f26"));
        assert!(!valid_sha("0577F26EB59ECCABF9A43F1AAF2C693048943532"));
    }
}

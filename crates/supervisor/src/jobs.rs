//! From a beneficiary's @mention (or a grant's starting point) to a running, attested worker.

use std::sync::Arc;

use anyhow::{bail, Context, Result};
use ellmender_core::compute::{self, BootInfo, InstanceHandle, Launch, Role, WorkerProgram};
use ellmender_core::envelope::{Budget, ThreadKind};
use ellmender_core::github::{render_thread, Comment, Gh, StartingPoint, Thread};
use ellmender_core::policy::{AwsCredentials, ComputeChoice};
use ellmender_core::gcp::{GcpToken, SCOPE_COMPUTE};
use ellmender_core::llm::Usage;
use ellmender_core::protocol::ComputeTime;
use ellmender_core::{now_unix, transcript};
use serde_json::json;

use crate::models::{self, Choice, NoModel};
use crate::audit::{self, Ledger, Takedowns};
use crate::federation;
use crate::grants::Grant;
use crate::mention::{mentions, Options};
use crate::state::{AppState, Finishing, Job, Sandbox};
use crate::store::Expect;
use crate::tasks::Attempt;
use crate::webhook::Post;

/// Below this remaining budget a grant is not used for a new job.
const MIN_LLM_USD: f64 = 0.5;
const MIN_COMPUTE_SECONDS: i64 = 15 * 60;

fn thread_key(repo: &str, kind: ThreadKind, number: u64) -> String {
    format!("{}#{kind:?}#{number}", repo.to_ascii_lowercase())
}

fn funding_marker(login: &str) -> String {
    format!("<!-- ellmender:funding-instructions:{} -->", login.to_ascii_lowercase())
}

fn comment_url(thread: &Thread, comment_id: &str) -> String {
    match thread.thread.kind {
        ThreadKind::Issue => format!("{}#issuecomment-{comment_id}", thread.url),
        ThreadKind::Discussion => format!("{}#discussioncomment-{comment_id}", thread.url),
    }
}

/// A new post in a public thread: if its author holds a grant and mentions the ellmender, work.
pub async fn on_post(state: &Arc<AppState>, post: &Post, attempt: &Attempt) -> Result<()> {
    if !mentions(&post.body, &state.cfg.mention) {
        return Ok(());
    }
    let gh = state.gh().await?;
    let thread = gh.thread(&post.repo, &post.thread).await?;
    let grants = state.grants().for_beneficiary(&post.author).await?;
    if grants.is_empty() {
        if !explained_recently(&thread, &post.author, now_unix()) {
            let here = post.comment_id.as_deref().map(|c| comment_url(&thread, c)).unwrap_or_else(|| thread.url.clone());
            gh.comment(&thread, &funding_instructions(state, &post.author, &here)).await?;
        }
        return Ok(());
    }
    let req = Request { thread: &thread, grants: &grants, requester: &post.author, focus: post.comment_id.as_deref(), body: &post.body };
    start_or_explain(state, &gh, req, attempt).await
}

/// Start at a grant's starting point, right after the grant was accepted.
pub async fn start_at(state: &Arc<AppState>, sp: &StartingPoint, grant: Arc<Grant>, attempt: &Attempt) -> Result<()> {
    let gh = state.gh().await?;
    let thread = gh.thread(&sp.repo, &sp.thread).await?;
    let req = Request {
        thread: &thread,
        grants: std::slice::from_ref(&grant),
        requester: &grant.header.beneficiaries[0],
        focus: sp.comment.as_deref(),
        body: "", // the funder has chosen the grant
    };
    start_or_explain(state, &gh, req, attempt).await
}

/// Whether the funding instructions for this user were posted in the thread during the last day.
/// Not longer, because their grant may have ended since.
fn explained_recently(thread: &Thread, login: &str, now: i64) -> bool {
    let marker = funding_marker(login);
    let posted_at = |c: &Comment| {
        time::OffsetDateTime::parse(&c.created_at, &time::format_description::well_known::Rfc3339).map_or(now, |t| t.unix_timestamp())
    };
    thread.comments.iter().any(|c| c.body.contains(&marker) && now - posted_at(c) < 86400)
}

/// The funding page, filled in for this beneficiary and starting point.
fn new_grant_url(state: &AppState, login: &str, here: &str) -> String {
    let q = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    format!("{}?beneficiary={}&starting_point={}", state.cfg.funding_page, q(login), q(here))
}

fn funding_instructions(state: &AppState, login: &str, here: &str) -> String {
    format!(
        "{marker}\n@{login} Hi! I am the ellmender, an autonomous AI maintainer. I only act for people whose work \
         is funded, and there is no active funding grant for you: none was made yet, or it has expired or was \
         revoked.\n\nTo have me work on your mentions, you (or anyone on your behalf) can create a funding grant \
         at {url} . While the grant lasts, every mention of me by you \
         starts work. Every prompt I receive, and the account ids behind the credentials, are published in the \
         [audit log](https://github.com/{audit}).",
        marker = funding_marker(login),
        url = new_grant_url(state, login, here),
        audit = state.cfg.audit_full(),
    )
}

/// How long the rest of a grant's compute budget lasts.
fn remaining_seconds(budget: &Budget, ledger: &Ledger, usd_per_hour: f64) -> i64 {
    match (budget.max_compute_usd, budget.max_compute_hours) {
        (Some(usd), _) => ((usd - ledger.spent_compute_usd) / usd_per_hour * 3600.0) as i64,
        (None, hours) => (hours.unwrap_or(0.0) * 3600.0) as i64 - ledger.compute_seconds,
    }
}

/// Whether the grant still gives access to the cloud that a job's VMs would run in. It did when it was
/// submitted, but the funder may have withdrawn the access since, or this version may not support it.
/// Only after a [`Refusal`] is it certain that trying again would not help.
async fn check_access(state: &AppState, grant: &Grant) -> Result<()> {
    let mut secret = grant.secret.clone();
    secret.funder_secret = None; // refused in new grants, but still good in older ones
    if let Err(e) = secret.validate(&state.cfg.llm) {
        return Err(refusal(format!("it is no longer supported and has to be submitted again: {e:#}")));
    }
    match secret.compute {
        ComputeChoice::Gcp => federation::gcp_token(state, grant.on_behalf(), &grant.secret, SCOPE_COMPUTE).await.map(drop),
        ComputeChoice::Aws => federation::aws_credentials(state, grant.on_behalf(), &grant.secret, None).await.map(drop),
    }
    .with_context(|| format!("I cannot access its {} account", cloud_name(secret.compute)))
}

fn cloud_name(compute: ComputeChoice) -> &'static str {
    match compute {
        ComputeChoice::Aws => "AWS",
        ComputeChoice::Gcp => "GCP",
    }
}

/// The one of the requester's grants whose id is, or starts with, `id`. Never another one instead.
fn chosen_grant<'a>(grants: &'a [Arc<Grant>], id: &str) -> Result<&'a Arc<Grant>> {
    let is = |g: &Arc<Grant>, whole: bool| {
        let full = g.header.grant_id.to_ascii_lowercase();
        if whole { full == id } else { full.starts_with(id) }
    };
    if let Some(g) = grants.iter().find(|g| is(g, true)) {
        return Ok(g);
    }
    let found: Vec<_> = grants.iter().filter(|g| is(g, false)).collect();
    let (why, candidates) = match found[..] {
        [g] => return Ok(g),
        [] => ("you have no active grant with the id that you gave", grants.iter().collect()),
        _ => ("several of your grants have an id that starts like this; give more of it", found),
    };
    let list: String = candidates.iter().map(|g| format!("- [`{}`]({})\n", g.header.grant_id, g.audit_url)).collect();
    Err(refusal(format!("{why}.\n\nYou can choose from these grants, newest first:\n\n{list}")))
}

/// The first grant (newest first) that still has enough budget and gives access, with its
/// remaining LLM dollars and compute seconds and the model to use. The error says what is wrong with each grant.
/// `chosen`: the requester named the only one of `grants`.
async fn pick_grant(state: &AppState, gh: &Gh, grants: &[Arc<Grant>], chosen: bool, new_grant_url: &str) -> Result<(Arc<Grant>, f64, i64, Choice)> {
    let mut problems = Vec::new();
    let mut may_recover = false;
    for g in grants {
        let problem = match g.secret.compute_usd_per_hour(&state.cfg.worker) {
            Err(e) => format!("{e:#}"),
            Ok(usd_per_hour) => {
                let (ledger, _) = Ledger::load(gh, &state.cfg, &g.header.grant_id).await?;
                let usd = g.header.budget.max_llm_usd - ledger.spent_llm_usd;
                let secs = remaining_seconds(&g.header.budget, &ledger, usd_per_hour);
                if usd < MIN_LLM_USD || secs < MIN_COMPUTE_SECONDS {
                    "its budget is used up".to_string()
                } else if state.grants().get(&g.header.grant_id).await?.is_none() {
                    "it was revoked".to_string()
                } else if let Err(e) = check_access(state, g).await {
                    may_recover |= !e.is::<Refusal>();
                    format!("{e:#}")
                } else {
                    match models::choose(state, g.on_behalf(), &g.secret).await {
                        Ok(choice) => return Ok((g.clone(), usd, secs, choice)),
                        Err(e) => {
                            may_recover |= !e.is::<NoModel>();
                            format!("{e:#}")
                        }
                    }
                }
            }
        };
        tracing::warn!(grant = %g.header.grant_id, "skipping grant: {problem}");
        problems.push((g.header.grant_id.as_str(), g.audit_url.as_str(), problem));
    }
    let why = no_usable_grant(&problems, chosen, new_grant_url);
    Err(if may_recover { anyhow::anyhow!(why) } else { refusal(why) })
}

/// `problems`: id, audit record and problem of each grant.
fn no_usable_grant(problems: &[(&str, &str, String)], chosen: bool, new_grant_url: &str) -> String {
    let (what, or) = match chosen {
        true => ("the grant that you chose cannot be used at the moment", "Mention me without `grant=` to use the newest of your grants that works. "),
        false => ("no funding grant for you can be used at the moment", ""),
    };
    let list: String = problems.iter().map(|(id, url, problem)| format!("- [grant `{}`]({url}): {problem}\n", &id[..12.min(id.len())])).collect();
    format!("{what}.\n\n{list}\n{or}You (or anyone on your behalf) can create a new grant at {new_grant_url} .")
}

// --- Job records in the state store ----------------------------------------------------------

const JOB_PK: &str = "job";
const THREAD_PK: &str = "thread";
/// Job records must fit a DynamoDB item (400 KB) after encryption and base64.
const MAX_RECORD_JSON: usize = 280_000;

pub async fn load(state: &AppState, id: &str) -> Result<Option<(Job, u64)>> {
    let Some(item) = state.store.get(JOB_PK, id).await? else { return Ok(None) };
    let plain = state.cipher.open(JOB_PK, id, &item.value)?;
    Ok(Some((serde_json::from_slice(&plain)?, item.version)))
}

/// Write a job record; `Ok(false)` if someone else changed it first.
pub async fn save(state: &AppState, job: &Job, expect: Expect) -> Result<bool> {
    let json = serde_json::to_vec(job)?;
    anyhow::ensure!(json.len() <= MAX_RECORD_JSON, "job record too large ({} bytes): the thread is too long", json.len());
    let sealed = state.cipher.seal(JOB_PK, &job.id, &json)?;
    // Records outlive their deadline by a day, so that the tick can always clean up.
    state.store.put(JOB_PK, &job.id, &sealed, expect, Some(job.deadline + 86_400)).await
}

/// Load, change and save a job record, retrying on concurrent changes. `f` returns `false` to
/// leave the record unchanged. Returns the job as saved (or as found), or `None` if it is gone.
pub async fn update(state: &AppState, id: &str, mut f: impl FnMut(&mut Job) -> bool) -> Result<Option<Job>> {
    for _ in 0..8 {
        let Some((mut job, ver)) = load(state, id).await? else { return Ok(None) };
        if !f(&mut job) {
            return Ok(Some(job));
        }
        if save(state, &job, Expect::Version(ver)).await? {
            return Ok(Some(job));
        }
    }
    bail!("job {id}: too many concurrent updates")
}

pub async fn list(state: &AppState) -> Result<Vec<Job>> {
    let mut out = Vec::new();
    for (id, item) in state.store.query(JOB_PK).await? {
        match state.cipher.open(JOB_PK, &id, &item.value).and_then(|p| Ok(serde_json::from_slice::<Job>(&p)?)) {
            Ok(j) => out.push(j),
            Err(e) => tracing::warn!(job = %id, "unreadable job record: {e:#}"),
        }
    }
    Ok(out)
}

/// Cached credentials are used for this long; they are valid for an hour.
const REUSE_SECS: i64 = 40 * 60;

/// An access token for managing the job's VMs on Google Cloud (cached per process).
pub async fn gcp_token(state: &AppState, job: &Job) -> Result<Option<GcpToken>> {
    let mut cache = state.gcp_tokens.lock().await;
    if let Some((t, at)) = cache.get(&job.id) {
        if now_unix() - at < REUSE_SECS {
            return Ok(Some(t.clone()));
        }
    }
    let token = federation::gcp_token(state, job.on_behalf(), &job.secret, SCOPE_COMPUTE).await?;
    if let Some(t) = &token {
        cache.insert(job.id.clone(), (t.clone(), now_unix()));
    }
    Ok(token)
}

/// Credentials for managing the job's VMs on AWS (sessions are cached per process).
async fn aws_credentials(state: &AppState, job: &Job) -> Result<Option<AwsCredentials>> {
    let mut cache = state.aws_sessions.lock().await;
    if let Some((c, at)) = cache.get(&job.id) {
        if now_unix() - at < REUSE_SECS {
            return Ok(Some(c.clone()));
        }
    }
    let Some((creds, expires_at)) = federation::aws_credentials(state, job.on_behalf(), &job.secret, None).await? else { return Ok(None) };
    if expires_at.is_some() {
        cache.insert(job.id.clone(), (creds.clone(), now_unix()));
    }
    Ok(Some(creds))
}

/// The credentials for the cloud that the job's VMs are in. Without them the call that needs them says so.
async fn cloud_access(state: &AppState, job: &Job) -> (Option<GcpToken>, Option<AwsCredentials>) {
    let result = match job.secret.compute {
        ComputeChoice::Gcp => gcp_token(state, job).await.map(|t| (t, None)),
        ComputeChoice::Aws => aws_credentials(state, job).await.map(|c| (None, c)),
    };
    result.unwrap_or_else(|e| {
        tracing::warn!(job = %job.id, "access to the funder's cloud: {e:#}");
        (None, None)
    })
}

// --- Starting --------------------------------------------------------------------------------

/// Why a request gets no job. Unlike after other errors, trying again would not help.
#[derive(Debug)]
struct Refusal(String);

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refusal {}

fn refusal(why: impl Into<String>) -> anyhow::Error {
    Refusal(why.into()).into()
}

/// What is asked for, and by whom.
struct Request<'a> {
    thread: &'a Thread,
    grants: &'a [Arc<Grant>],
    requester: &'a str,
    /// Id of the comment that asks, if it is not the opening post.
    focus: Option<&'a str>,
    /// The post that asks, which may choose the grant.
    body: &'a str,
}

impl Request<'_> {
    fn focus_url(&self) -> Option<String> {
        self.focus.map(|c| comment_url(self.thread, c))
    }
}

/// Start work, or tell the requester why not. An error asks for another attempt.
async fn start_or_explain(state: &Arc<AppState>, gh: &Gh, req: Request<'_>, attempt: &Attempt) -> Result<()> {
    let Err(e) = start(state, gh, &req, attempt).await else { return Ok(()) };
    if !attempt.last && !e.is::<Refusal>() {
        return Err(e);
    }
    gh.comment(req.thread, &format!("@{} I could not start work on this: {e:#}", req.requester)).await
}

/// An attempt continues where the one before stopped. The thread's lock names the task that holds it
/// and its job; the job's record is saved before anything is published; publishing and launching can
/// be repeated.
async fn start(state: &Arc<AppState>, gh: &Gh, req: &Request<'_>, attempt: &Attempt) -> Result<()> {
    let tkey = thread_key(&req.thread.repo, req.thread.thread.kind, req.thread.thread.number);
    let lock = state.store.get(THREAD_PK, &tkey).await?;
    let reserved = lock.as_ref().and_then(|i| i.value.strip_prefix(&format!("{} ", attempt.task)));
    let saved = match reserved {
        Some(id) => load(state, id).await?.map(|(job, _)| job),
        None => None,
    };
    let job = match saved {
        Some(job) => job,
        None => match create(state, gh, req, &tkey, reserved, attempt).await {
            Ok(job) => job,
            Err(e) => {
                if attempt.last || e.is::<Refusal>() {
                    release(state, &tkey, attempt).await;
                }
                return Err(e);
            }
        },
    };
    if job.finishing.is_some() || job.attempts > 1 || (job.instance.is_some() && job.sandbox.instance.is_some()) {
        return Ok(()); // an earlier attempt got that far
    }
    let launched = async {
        announce(state, gh, req, &job).await?;
        launch_both(state, &job).await
    };
    match launched.await {
        // This also tells the requester, and releases the thread.
        Err(e) if attempt.last || e.is::<Refusal>() => finish(state, &job.id, &format!("I could not start work on this: {e:#}"), false).await,
        result => result,
    }
}

/// Give up the thread's lock, if this task holds it.
async fn release(state: &AppState, tkey: &str, attempt: &Attempt) {
    if let Ok(Some(item)) = state.store.get(THREAD_PK, tkey).await {
        if item.value.starts_with(&format!("{} ", attempt.task)) {
            let _ = state.store.delete(THREAD_PK, tkey).await;
        }
    }
}

/// Choose a grant, lock the thread and save the job's record. `reserved` is the job id, if an
/// earlier attempt has locked the thread.
async fn create(state: &AppState, gh: &Gh, req: &Request<'_>, tkey: &str, reserved: Option<&str>, attempt: &Attempt) -> Result<Job> {
    let cfg = &state.cfg;
    let (thread, requester) = (req.thread, req.requester);
    let (takedowns, _) = Takedowns::load(gh, cfg).await?;
    if takedowns.contains(&thread.repo) {
        return Err(refusal("this repository is under a legal hold"));
    }
    let here = req.focus_url().unwrap_or_else(|| thread.url.clone());
    let new_grant_url = new_grant_url(state, requester, &here);
    let options = Options::parse(req.body, &cfg.mention).map_err(|e| refusal(format!("{e:#}")))?;
    let chosen = options.grant.as_deref().map(|id| chosen_grant(req.grants, id)).transpose()?;
    let grants = chosen.map_or(req.grants, std::slice::from_ref);
    let (grant, remaining_usd, remaining_secs, choice) = pick_grant(state, gh, grants, chosen.is_some(), &new_grant_url).await?;
    let cap_secs = cfg.max_job_minutes as i64 * 60;
    let max_secs = cap_secs.min(remaining_secs);
    let job_id = match reserved {
        Some(id) => id.to_string(),
        None => {
            let id = format!("{}-{}", now_unix(), hex::encode(rand::random::<[u8; 6]>()));
            // One job per thread: a lock item that expires by itself should a finish never happen.
            let until = now_unix() + max_secs + 3600;
            if !state.store.put(THREAD_PK, tkey, &format!("{} {id}", attempt.task), Expect::Absent, Some(until)).await? {
                return Err(refusal("I am already working on this thread; mention me again when the current job has finished"));
            }
            id
        }
    };
    let started_at: i64 = job_id.split('-').next().unwrap_or_default().parse().context("job id")?;

    let worker = cfg.worker.programs.first().cloned();
    anyhow::ensure!(worker.is_some() || cfg.insecure_dev_mode, "no worker program is configured ([[worker.programs]])");
    let secret = grant.secret.clone();
    let compute_usd_per_hour = secret.compute_usd_per_hour(&cfg.worker)?;
    let runner_usd_per_hour = if cfg.review_changes { secret.runner_usd_per_hour(&cfg.worker)? } else { 0.0 };
    let audit_dir = audit::job_dir(started_at, requester, &thread.repo, &thread.thread, req.focus);
    // The posts live on in the prompt; the record keeps only what is needed to comment.
    let bare_thread = Thread { body: String::new(), comments: Vec::new(), ..thread.clone() };
    let job = Job {
        id: job_id,
        header: grant.header.clone(),
        model: choice.model.id.into(),
        model_note: choice.note(secret.llm),
        secret,
        thread: bare_thread,
        thread_key: tkey.to_string(),
        prompt: render_thread(thread, requester, req.focus_url().as_deref()),
        audit_url: audit::record_url(cfg, &audit_dir),
        audit_dir,
        started_at,
        launched_at: started_at,
        deadline: started_at + max_secs,
        max_llm_usd: remaining_usd,
        instance: None,
        sandbox: Sandbox { number: 1, ..Default::default() },
        review: cfg.review_changes,
        runner: Default::default(),
        runner_since: None,
        runner_max_secs: 0,
        runner_seconds: 0,
        time: ComputeTime {
            budget_end: started_at.saturating_add(remaining_secs),
            cap: started_at + cap_secs,
            runner_price: runner_usd_per_hour / compute_usd_per_hour,
        },
        runner_usd_per_hour,
        session: None,
        handshake: None,
        attested: None,
        boot_script: worker.as_ref().map(WorkerProgram::boot_script),
        worker,
        prompts: Default::default(),
        github_repos: Vec::new(),
        usage: Default::default(),
        usage_base: Default::default(),
        attempts: 1,
        interruptions: 0,
        org_actions_done: 0,
        last_report: None,
        finishing: None,
        requester: requester.to_string(),
        funder_id: grant.funder_id,
        compute_usd_per_hour,
        live_bucket: grant.live.as_ref().map(|l| l.bucket.clone()),
    };
    // From here on, the tick can clean up whatever happens next.
    anyhow::ensure!(save(state, &job, Expect::Absent).await?, "job id collision");
    Ok(job)
}

/// Publish the exact prompt before acting on it, book the job, and tell the thread. Repeating
/// this changes nothing.
async fn announce(state: &AppState, gh: &Gh, req: &Request<'_>, job: &Job) -> Result<()> {
    let cfg = &state.cfg;
    let (job_id, model, grant_id) = (&job.id, job.model(), &job.header.grant_id);
    // Its funding identity was determined and published when the grant was accepted.
    let grant = state.grants().get(grant_id).await?.ok_or_else(|| refusal("the grant has ended"))?;
    let record = json!({
        "job_id": job_id,
        "thread": job.thread.url,
        "request": req.focus_url(),
        "repo": job.thread.repo,
        "beneficiary": req.requester,
        "grant_id": grant_id,
        "grant_record": grant.audit_url,
        "budget": {"max_llm_usd_for_job": job.max_llm_usd, "deadline": job.deadline, "compute_usd_per_hour": job.compute_usd_per_hour,
            "runner_usd_per_hour": job.review.then_some(job.runner_usd_per_hour)},
        "funding_identity": grant.identity,
        "model": model.id,
        "provider_model_id": model.id_for(job.secret.llm),
        "model_note": job.model_note,
        "llm_provider": job.secret.llm,
        "compute_provider": job.secret.compute,
        "spot": job.header.spot,
        "changes_reviewed": job.review,
        "supervisor_version": env!("CARGO_PKG_VERSION"),
        "worker": job.worker,
        // What PCR 8 of its VMs shows.
        "boot_script": job.boot_script,
        "worker_vms": cfg.worker,
        "attestation": if cfg.insecure_dev_mode { "UNATTESTED (insecure_dev_mode)" } else { "required" },
    });
    let viewer_url = cfg.viewer_job_url(&job.audit_dir);
    let record_md = format!(
        "# ellmender job `{job_id}`\n\nThis record was published **before** the job acted.\n\n\
         - Request: <{}> by {}\n- Paid by: {}\n- Transcript: {}\n- Outcome: [result]({}), once the job has ended\n\n\
         ```json\n{}\n```\n\n## User prompt (verbatim)\n\n`````text\n{}\n`````\n\n\
         The system prompt is the constitution in worker {} plus the job facts above.\n",
        req.focus_url().as_deref().unwrap_or(&job.thread.url),
        audit::person(req.requester),
        audit::grant_link(cfg, grant_id),
        audit::transcript_links(cfg, &job.audit_dir),
        audit::result_url(cfg, &job.audit_dir),
        serde_json::to_string_pretty(&record)?,
        job.prompt,
        job.worker.as_ref().map_or("(unknown)", |w| &w.version),
    );
    if !audit::write_record(gh, cfg, &job.audit_dir, &record_md, job_id).await? {
        return Err(refusal("the same post has just started another job; mention me again in a minute"));
    }
    Ledger::update(gh, cfg, grant_id, |l| {
        l.beneficiaries = job.header.beneficiaries.clone();
        if !l.jobs.contains(job_id) {
            l.jobs.push(job_id.clone());
        }
        if !l.job_dirs.contains(&job.audit_dir) {
            l.job_dirs.push(job.audit_dir.clone());
        }
    })
    .await?;

    let audit_url = &job.audit_url;
    if req.thread.comments.iter().any(|c| c.body.contains(audit_url)) {
        return Ok(());
    }
    let model_note = job.model_note.as_ref().map(|n| format!("\n\n{n}")).unwrap_or_default();
    let follow = viewer_url.map(|u| format!(" [Follow the work here]({u}).")).unwrap_or_default();
    gh.comment(
        &job.thread,
        &format!(
            "Working on this for @{} (funded by [grant `{}`]({}), compute in {} account `{}`). \
             The prompt is in the [audit record]({audit_url}).{follow}{model_note}",
            req.requester,
            &grant_id[..12.min(grant_id.len())],
            grant.audit_url,
            cloud_name(job.secret.compute),
            grant.identity.compute.account_id,
        ),
    )
    .await
}

/// Most proxy VMs that may be started for a job (first attempt plus resumes).
const MAX_ATTEMPTS: u32 = 4;
/// Most sandbox VMs that may be lost before a job gets no other.
const MAX_SANDBOX_LOSSES: u32 = 6;
/// A job is not resumed with less time than this left.
const MIN_RESUME_SECS: i64 = 15 * 60;
/// A job whose worker VM has not been recorded after this long failed to launch.
const LAUNCH_GRACE_SECS: i64 = 10 * 60;
/// How long the tick then tries to launch them again.
const RELAUNCH_SECS: i64 = 3 * 60;

/// Start the job's current proxy or sandbox VM. `None` in insecure dev mode.
async fn launch(state: &AppState, job: &Job, role: Role) -> Result<Option<InstanceHandle>> {
    let cfg = &state.cfg;
    let (number, spot) = match role {
        Role::Proxy => (job.attempts, false),
        Role::Sandbox => (job.sandbox.number, job.use_spot()),
        // Short-lived, and losing it would cost another review.
        Role::Runner => (job.runner.number, false),
    };
    let left = (job.deadline - now_unix()).max(60);
    if cfg.insecure_dev_mode {
        tracing::warn!(job = %job.id, role = role.name(), number, "insecure_dev_mode: not launching a VM; start the worker manually");
        return Ok(None);
    }
    let launch = Launch {
        boot: BootInfo {
            job_id: job.id.clone(),
            supervisor_url: cfg.public_url.clone(),
            role,
            codex: role == Role::Proxy && job.secret.llm == ellmender_core::policy::Provider::OpenaiChatgpt,
        },
        script: job.boot_script()?,
        number,
        spot,
        max_runtime_secs: if role == Role::Runner { left.min(job.runner_max_secs) } else { left } as u64,
    };
    let handle = match job.secret.compute {
        ComputeChoice::Gcp => {
            let g = job.secret.gcp.as_ref().context("GCP credentials missing")?;
            let token = gcp_token(state, job).await?.context("GCP token")?;
            compute::launch_gcp(&state.http, &token, &g.zone, &cfg.worker, &launch).await?
        }
        ComputeChoice::Aws => {
            let creds = aws_credentials(state, job).await?.context("AWS credentials missing")?;
            compute::launch_aws(&state.http, &creds, &cfg.worker, &launch).await?
        }
    };
    tracing::info!(job = %job.id, role = role.name(), number, spot, "VM launched");
    Ok(Some(handle))
}

/// Start those of a job's two VMs that `job` does not name yet, and record them, also if only one
/// started, so that finishing the job terminates it.
async fn launch_both(state: &AppState, job: &Job) -> Result<()> {
    let missing = |known: &Option<InstanceHandle>, role| {
        let known = known.clone();
        async move {
            match known {
                Some(handle) => Ok(Some(handle)),
                None => launch(state, job, role).await,
            }
        }
    };
    let (proxy, sandbox) = tokio::join!(missing(&job.instance, Role::Proxy), missing(&job.sandbox.instance, Role::Sandbox));
    update(state, &job.id, |j| {
        j.instance = proxy.as_ref().ok().cloned().flatten();
        j.sandbox.instance = sandbox.as_ref().ok().cloned().flatten();
        true
    })
    .await?;
    let failed = |vm| format!("the {vm} VM could not be started in the funder's {} account", cloud_name(job.secret.compute));
    proxy.with_context(|| failed("proxy"))?;
    sandbox.with_context(|| failed("sandbox"))?;
    Ok(())
}

/// The proxy lost its sandbox VM `lost`: start another one, unless that has already happened.
pub async fn replace_sandbox(state: &AppState, job_id: &str, lost: u32) -> Result<()> {
    let mut old = None;
    let mut replace = false;
    let found = update(state, job_id, |j| {
        (old, replace) = (None, false);
        if j.finishing.is_some() || j.sandbox.number != lost || j.sandbox.unavailable.is_some() {
            return false;
        }
        old = j.sandbox.instance.take();
        j.interruptions += 1;
        replace = j.interruptions <= MAX_SANDBOX_LOSSES;
        j.sandbox = Sandbox {
            number: lost + 1,
            unavailable: (!replace).then(|| "too many sandbox VMs were lost".to_string()),
            ..Default::default()
        };
        true
    })
    .await?;
    let Some(job) = found else { return Ok(()) };
    if let Some(h) = &old {
        terminate(state, &job, h).await;
    }
    if !replace {
        return Ok(());
    }
    tracing::info!(%job_id, number = job.sandbox.number, "replacing the sandbox VM");
    let launched = launch(state, &job, Role::Sandbox).await;
    let mut recorded = false;
    update(state, job_id, |j| {
        recorded = j.finishing.is_none() && j.sandbox.number == job.sandbox.number;
        if recorded {
            match &launched {
                Ok(handle) => j.sandbox.instance = handle.clone(),
                Err(e) => j.sandbox.unavailable = Some(format!("no other sandbox VM could be started: {e:#}")),
            }
        }
        recorded
    })
    .await?;
    if let (false, Ok(Some(h))) = (recorded, &launched) {
        terminate(state, &job, h).await; // the job ended meanwhile
    }
    Ok(())
}

/// The proxy wants runner VM `number`, or no longer needs it. Starts it if it is the next one, after
/// ending the one before, so that a job has at most one, and if the budget lasts for `max_secs` of it. A
/// repeated request changes nothing.
pub async fn runner(state: &AppState, job_id: &str, number: u32, stop: bool, max_secs: i64) -> Result<()> {
    let (mut old, mut start) = (None, false);
    let found = update(state, job_id, |j| {
        (old, start) = (None, false);
        if j.finishing.is_some() || !j.review {
            return false;
        }
        if stop {
            let current = j.runner.number == number && j.runner_since.is_some();
            if current {
                old = j.stop_runner(now_unix());
            }
            return current;
        }
        if j.runner.number.checked_add(1) != Some(number) {
            return false;
        }
        old = j.stop_runner(now_unix());
        start = (1..=j.time.longest_runner(now_unix())).contains(&max_secs);
        j.runner = Sandbox {
            number,
            unavailable: (!start).then(|| "the job's budget or time does not last for it".to_string()),
            ..Default::default()
        };
        if start {
            j.runner_since = Some(now_unix());
            j.runner_max_secs = max_secs;
        }
        true
    })
    .await?;
    let Some(job) = found else { return Ok(()) };
    if let Some(h) = &old {
        terminate(state, &job, h).await;
    }
    if !start {
        return Ok(());
    }
    let launched = launch(state, &job, Role::Runner).await;
    let mut recorded = false;
    update(state, job_id, |j| {
        recorded = j.finishing.is_none() && j.runner.number == number && j.runner_since.is_some();
        if recorded {
            match &launched {
                Ok(handle) => j.runner.instance = handle.clone(),
                Err(e) => {
                    j.runner.unavailable = Some(format!("it could not be started: {e:#}"));
                    j.runner_since = None;
                }
            }
        }
        recorded
    })
    .await?;
    if let (false, Ok(Some(h))) = (recorded, &launched) {
        terminate(state, &job, h).await; // the job ended meanwhile
    }
    Ok(())
}

async fn terminate(state: &AppState, job: &Job, handle: &InstanceHandle) {
    let (gcp, aws) = cloud_access(state, job).await;
    if let Err(e) = compute::terminate(&state.http, handle, gcp.as_ref(), aws.as_ref()).await {
        tracing::warn!(job = %job.id, "terminating worker failed: {e:#}");
    }
}

// --- The tick --------------------------------------------------------------------------------

/// Runs every minute: finishes what is half-finished, enforces deadlines, and notices workers
/// that disappeared (spot reclamation, crashes).
pub async fn tick(state: &Arc<AppState>) -> Result<()> {
    let now = now_unix();
    for job in list(state).await? {
        let result = if job.finishing.is_some() {
            complete_finish(state, &job.id).await
        } else if now >= job.deadline {
            finish(state, &job.id, "The job reached its deadline and was stopped.", false).await
        } else {
            match &job.instance {
                // The launch was interrupted. If its VMs exist, this only records them.
                None if !state.cfg.insecure_dev_mode && now - job.launched_at.max(job.started_at) > LAUNCH_GRACE_SECS => {
                    match launch_both(state, &job).await {
                        Err(e) if now - job.launched_at.max(job.started_at) > LAUNCH_GRACE_SECS + RELAUNCH_SECS => {
                            finish(state, &job.id, &format!("The worker VMs could not be started: {e:#}"), false).await
                        }
                        result => result,
                    }
                }
                None => Ok(()),
                Some(handle) => {
                    let (gcp, aws) = cloud_access(state, &job).await;
                    match compute::is_alive(&state.http, handle, gcp.as_ref(), aws.as_ref()).await {
                        Ok(true) => Ok(()),
                        Ok(false) => resume(state, &job.id, job.attempts, "the worker VM disappeared").await,
                        Err(e) => {
                            tracing::warn!(job = %job.id, "liveness check failed: {e:#}");
                            Ok(()) // don't resume on a transient API error
                        }
                    }
                }
            }
        };
        if let Err(e) = result {
            tracing::warn!(job = %job.id, "tick: {e:#}");
        }
    }
    Ok(())
}

/// The usage of the job's current proxy VM: as it reported, or as of the last transcript it
/// published, whichever is later.
async fn current_usage(state: &AppState, gh: &Gh, job: &Job) -> Usage {
    match transcript::usage(gh, &state.cfg.transcripts_full(), &job.audit_dir, job.attempts).await {
        Ok(published) if published.output_tokens > job.usage.output_tokens => published,
        Ok(_) => job.usage.clone(),
        Err(e) => {
            tracing::warn!(job = %job.id, "cannot read the usage from the transcript: {e:#}");
            job.usage.clone()
        }
    }
}

/// Continue a job whose proxy VM was lost on two fresh VMs, if it is still at `attempt` (so that
/// it is not resumed twice).
pub async fn resume(state: &Arc<AppState>, job_id: &str, attempt: u32, reason: &str) -> Result<()> {
    let Some((job, _)) = load(state, job_id).await? else { return Ok(()) };
    let usage = current_usage(state, &state.gh().await?, &job).await;
    let mut old_handles = Vec::new();
    let mut give_up = None;
    let mut changed = false;
    let claimed = update(state, job_id, |j| {
        changed = false;
        if j.finishing.is_some() || j.attempts != attempt {
            return false;
        }
        changed = true;
        old_handles = j.instance.take().into_iter().chain(j.sandbox.instance.take()).chain(j.stop_runner(now_unix())).collect();
        j.sandbox = Sandbox { number: j.sandbox.number + 1, ..Default::default() };
        j.session = None;
        j.handshake = None;
        j.last_report = None;
        j.attested = None;
        j.launched_at = now_unix();
        j.usage = Default::default();
        j.usage_base.add(&usage);
        let out_of_time = j.deadline - now_unix() < MIN_RESUME_SECS;
        give_up = if out_of_time {
            Some("too little time is left")
        } else if j.attempts >= MAX_ATTEMPTS {
            Some("it was interrupted too often")
        } else {
            None
        };
        if give_up.is_none() {
            j.attempts += 1;
        }
        true
    })
    .await?;
    let Some(job) = claimed else { return Ok(()) };
    if !changed {
        return Ok(()); // finished meanwhile, or another caller already resumed this attempt
    }
    // Make sure the old proxy is gone before another one may attest for this job.
    for h in &old_handles {
        terminate(state, &job, h).await;
    }
    if let Some(why) = give_up {
        return finish(state, job_id, &format!("The worker was interrupted ({reason}) and the job was stopped because {why}."), false).await;
    }
    tracing::info!(%job_id, attempt = job.attempts, reason, "resuming job");
    if let Err(e) = launch_both(state, &job).await {
        return finish(state, job_id, &format!("The worker was interrupted ({reason}) and no replacement could be started: {e:#}"), false).await;
    }
    Ok(())
}

/// Stop a job: tear down the worker, settle the ledger, publish the result. Idempotent, and
/// safe to call concurrently: the first caller's summary wins.
pub async fn finish(state: &Arc<AppState>, job_id: &str, summary: &str, by_worker: bool) -> Result<()> {
    let found = update(state, job_id, |j| {
        if j.finishing.is_some() {
            return false; // already being finished: complete it below, with the first summary
        }
        j.finishing = Some(Finishing { summary: summary.to_string(), by_worker, at: now_unix(), settled: false, published: false });
        true
    })
    .await?;
    if found.is_none() {
        return Ok(());
    }
    complete_finish(state, job_id).await
}

/// The steps of finishing. Each step that must not happen twice is claimed in the record first;
/// a crash in between loses the step rather than repeating it.
pub async fn complete_finish(state: &Arc<AppState>, job_id: &str) -> Result<()> {
    let Some((mut job, _)) = load(state, job_id).await? else { return Ok(()) };
    let Some(fin) = job.finishing.clone() else { return Ok(()) };
    let cfg = &state.cfg;
    for handle in job.instance.iter().chain(&job.sandbox.instance).chain(&job.runner.instance) {
        terminate(state, &job, handle).await;
    }
    let compute_secs = fin.at - job.started_at;
    let runner_secs = job.runner_seconds_until(fin.at);
    let compute_usd = (compute_secs as f64 * job.compute_usd_per_hour + runner_secs as f64 * job.runner_usd_per_hour) / 3600.0;
    let gh = state.gh().await?;
    if !fin.by_worker {
        job.usage = current_usage(state, &gh, &job).await;
    }
    let total = job.total_usage();
    let usd = total.usd(job.model());

    let mut claimed = false;
    update(state, job_id, |j| {
        claimed = false;
        match &mut j.finishing {
            Some(f) if !f.settled => {
                f.settled = true;
                claimed = true;
                true
            }
            _ => false,
        }
    })
    .await?;
    if claimed {
        Ledger::update(&gh, cfg, &job.header.grant_id, |l| {
            l.spent_llm_usd += usd;
            l.compute_seconds += compute_secs;
            l.spent_compute_usd += compute_usd;
        })
        .await?;
    }

    let mut claimed = false;
    update(state, job_id, |j| {
        claimed = false;
        match &mut j.finishing {
            Some(f) if !f.published => {
                f.published = true;
                claimed = true;
                true
            }
            _ => false,
        }
    })
    .await?;
    if claimed {
        let attested = |a: &Option<ellmender_core::attest::AttestedWorker>| {
            a.as_ref().map(|a| format!("{} {}", a.platform, a.measurement)).unwrap_or_else(|| "none".into())
        };
        let runners = if job.review {
            let attested = if job.runner.number == 0 { String::new() } else { format!(" (the last attested as `{}`)", attested(&job.runner.attested)) };
            format!("- runner VMs for approved scripts: {}, {} min{attested}\n", job.runner.number, runner_secs / 60)
        } else {
            String::new()
        };
        let program = job.worker.as_ref().map_or_else(String::new, |w| {
            let reviewer = if job.review { format!(", reviewer's prompt `{}`", job.prompts.reviewer) } else { String::new() };
            format!("- worker: {} (`{}`), with constitution `{}`{reviewer}\n", w.version, w.sha256, job.prompts.constitution)
        });
        let result = format!(
            "# Result of job `{job_id}`\n\nWork on <{}> for {}, paid by {}. See the [request]({}) and the transcript {}.\n\n- finished by: {}\n- estimated LLM cost: ${usd:.2}\n- tokens: {} in ({} of them cache-write) / {} out / {} cache-read\n\
             - compute: {} min, ${compute_usd:.2} at on-demand list prices\n- proxy VMs: {}, sandbox VMs lost: {}\n- attested proxy: `{}`\n- attested sandbox: `{}`\n{runners}{program}\n## Summary\n\n{}\n",
            job.thread.url,
            audit::person(&job.requester),
            audit::grant_link(cfg, &job.header.grant_id),
            job.audit_url,
            audit::transcript_links(cfg, &job.audit_dir),
            if fin.by_worker { "worker" } else { "supervisor" },
            total.input_tokens,
            total.cache_write_input_tokens,
            total.output_tokens,
            total.cache_read_input_tokens,
            compute_secs / 60,
            job.attempts,
            job.interruptions,
            attested(&job.attested),
            attested(&job.sandbox.attested),
            fin.summary,
        );
        let url = audit::write(&gh, cfg, &format!("{}/result.md", job.audit_dir), &result, &format!("job {job_id}: result")).await?;
        if !fin.by_worker {
            gh.comment(&job.thread, &format!("{} ([job result]({url}))", fin.summary)).await?;
        }
    }
    state.store.delete(JOB_PK, job_id).await?;
    state.store.delete(THREAD_PK, &job.thread_key).await?;
    state.gcp_tokens.lock().await.remove(job_id);
    state.aws_sessions.lock().await.remove(job_id);
    Ok(())
}

/// Stop every running job paid for by a grant (used when the grant is revoked).
pub async fn stop_grant_jobs(state: &Arc<AppState>, grant_id: &str, reason: &str) {
    let jobs = match list(state).await {
        Ok(j) => j,
        Err(e) => {
            tracing::warn!("listing jobs: {e:#}");
            return;
        }
    };
    for job in jobs.into_iter().filter(|j| j.header.grant_id == grant_id) {
        if let Err(e) = finish(state, &job.id, reason, false).await {
            tracing::warn!(job = %job.id, "stopping job of revoked grant: {e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn compute_budgets_last_as_long_as_the_list_price_allows() {
        use super::{remaining_seconds, Budget, Ledger};
        let budget = |usd, hours| Budget { max_llm_usd: 1.0, max_compute_usd: usd, max_compute_hours: hours };
        let ledger = Ledger { spent_compute_usd: 0.5, compute_seconds: 1800, ..Default::default() };
        assert_eq!(remaining_seconds(&budget(Some(1.0), None), &ledger, 0.25), 7200);
        assert!(remaining_seconds(&budget(Some(0.25), None), &ledger, 0.25) < 0);
        // Older grants: hours.
        assert_eq!(remaining_seconds(&budget(None, Some(1.0)), &ledger, 0.25), 1800);
        let old: Ledger = serde_json::from_str(r#"{"grant_id":"g","beneficiary":"alice","spent_llm_usd":1.0,"compute_seconds":5,"jobs":[]}"#).unwrap();
        assert_eq!((old.beneficiaries, old.spent_compute_usd), (vec!["alice".to_string()], 0.0));
    }
}

#[cfg(test)]
pub(crate) mod store_tests {
    use super::*;
    use crate::state::Job;
    use ellmender_core::envelope::{Header, SupervisorKey, ThreadRef};
    use ellmender_core::policy::{ComputeChoice, Provider, SecretPayload};

    pub(crate) fn test_state(path: std::path::PathBuf) -> Arc<AppState> {
        use rsa::pkcs1::EncodeRsaPrivateKey;
        // Smaller ones cannot sign; one for all tests, as they are slow to make.
        static PEM: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        let pem = PEM.get_or_init(|| {
            let key = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
            key.to_pkcs1_pem(Default::default()).unwrap().to_string()
        });
        let cfg = crate::config::Config::parse(include_str!("../../../supervisor.example.toml")).unwrap();
        let key = SupervisorKey::generate();
        let http = reqwest::Client::new();
        Arc::new(AppState {
            app: ellmender_core::github::App::new(http.clone(), 1, cfg.org.clone(), pem.as_bytes()).unwrap(),
            cfg,
            cipher: crate::store::StateCipher::new(key.state_key()),
            key,
            webhook_secret: b"s".to_vec(),
            pypi_token: None,
            testpypi_token: None,
            npm_token: None,
            sign_in: None,
            http,
            store: crate::store::Store::File(crate::store::FileStore::open(path).unwrap()),
            dispatcher: crate::tasks::Dispatcher::Local,
            aws: None,
            federation: crate::federation::Federation::None,
            gcp_tokens: Default::default(),
            aws_sessions: Default::default(),
        })
    }

    pub(crate) fn test_job(id: &str) -> Job {
        Job {
            id: id.into(),
            header: Header {
                v: 1,
                kid: String::new(),
                epk: String::new(),
                beneficiaries: vec!["alice".into()],
                starting_point: None,
                grant_id: "g".repeat(32),
                created_at: 0,
                expires_at: now_unix() + 3600,
                budget: Budget { max_llm_usd: 5.0, max_compute_usd: Some(1.0), max_compute_hours: None },
                spot: true,
            },
            secret: SecretPayload {
                llm: Provider::AnthropicApi,
                model: None,
                compute: ComputeChoice::Aws,
                aws: None,
                aws_role: None,
                gcp: None,
                funder_secret: None,
                anthropic_api_key: Some("sk-ant-SECRET".into()),
                openai_api_key: None,
                codex_auth: None,
                consent_publish_identity: true,
            },
            thread: Thread {
                repo: "ellmender/proposals".into(),
                thread: ThreadRef { kind: ThreadKind::Issue, number: 1 },
                node_id: String::new(),
                url: "https://github.com/ellmender/proposals/issues/1".into(),
                title: "t".into(),
                author: "alice".into(),
                body: String::new(),
                comments: vec![],
            },
            thread_key: "k".into(),
            prompt: "p".into(),
            audit_dir: "jobs/x".into(),
            audit_url: "u".into(),
            started_at: now_unix(),
            launched_at: 0,
            deadline: now_unix() + 3600,
            max_llm_usd: 5.0,
            instance: None,
            sandbox: Sandbox { number: 1, ..Default::default() },
            review: false,
            runner: Default::default(),
            runner_since: None,
            runner_max_secs: 0,
            runner_seconds: 0,
            time: Default::default(),
            runner_usd_per_hour: 0.0,
            session: None,
            handshake: None,
            attested: None,
            worker: None,
            boot_script: None,
            prompts: Default::default(),
            github_repos: vec![],
            usage: Default::default(),
            usage_base: Default::default(),
            attempts: 1,
            interruptions: 0,
            org_actions_done: 0,
            last_report: None,
            finishing: None,
            requester: String::new(),
            funder_id: None,
            compute_usd_per_hour: 0.0,
            live_bucket: None,
            model: String::new(),
            model_note: None,
        }
    }

    #[test]
    fn funding_instructions_are_repeated_after_a_day() {
        let mut thread = test_job("j").thread;
        assert!(!explained_recently(&thread, "alice", 0));
        thread.comments.push(Comment {
            id: "1".into(),
            author: "ellmender[bot]".into(),
            body: format!("{}\nHi!", funding_marker("Alice")),
            created_at: "1970-01-02T00:00:00Z".into(),
        });
        assert!(explained_recently(&thread, "alice", 86400 + 60));
        assert!(!explained_recently(&thread, "bob", 86400 + 60));
        assert!(!explained_recently(&thread, "alice", 2 * 86400));
    }

    /// A grant can outlive its access: what was once accepted may be neither a key nor a pool now.
    #[tokio::test]
    async fn unusable_grants_are_explained() {
        let path = std::env::temp_dir().join(format!("ellmender-unusable-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let state = test_state(path.clone());
        let job = test_job("j");
        let mut secret = job.secret;
        secret.compute = ComputeChoice::Gcp;
        secret.anthropic_api_key = Some("sk-ant-0123456789abcdef".into());
        secret.gcp = Some(serde_json::from_value(json!({"delegated_project": "my-project", "zone": "us-central1-a"})).unwrap());
        let identity = serde_json::from_value(json!({
            "llm": {"provider": "anthropic", "account_id": "a"}, "compute": {"provider": "gcp", "account_id": "my-project"}
        }))
        .unwrap();
        let grant = Grant { header: job.header, secret, identity, audit_url: "u".into(), funder_id: None, live: None };
        let problem = format!("{:#}", check_access(&state, &grant).await.unwrap_err());
        assert!(problem.starts_with("it is no longer supported and has to be submitted again: "), "{problem}");

        let url = new_grant_url(&state, "alice", "https://github.com/ellmender/x/issues/1");
        let text = no_usable_grant(&[("00112233445566778899", "https://audit", problem)], false, &url);
        assert!(text.contains("- [grant `001122334455`](https://audit): it is no longer supported"), "{text}");
        assert!(text.contains("?beneficiary=alice&starting_point=https%3A%2F%2Fgithub.com"), "{text}");
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn job_records_are_encrypted_versioned_and_bounded() {
        let path = std::env::temp_dir().join(format!("ellmender-jobs-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let state = test_state(path.clone());
        let mut job = test_job("j1");
        assert!(save(&state, &job, Expect::Absent).await.unwrap());
        assert!(!save(&state, &job, Expect::Absent).await.unwrap(), "ids are unique");
        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert!(!on_disk.contains("sk-ant-SECRET"), "credentials are encrypted at rest");

        // Optimistic concurrency: a stale writer loses, `update` retries on fresh state.
        let (_, v1) = load(&state, "j1").await.unwrap().unwrap();
        update(&state, "j1", |j| {
            j.attempts = 2;
            true
        })
        .await
        .unwrap();
        assert!(!save(&state, &job, Expect::Version(v1)).await.unwrap(), "stale version rejected");
        assert_eq!(load(&state, "j1").await.unwrap().unwrap().0.attempts, 2);

        job.prompt = "x".repeat(MAX_RECORD_JSON);
        assert!(save(&state, &job, Expect::Version(v1)).await.is_err(), "must fit a store item");
        assert_eq!(list(&state).await.unwrap().len(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn every_approved_script_gets_a_new_runner() {
        let path = std::env::temp_dir().join(format!("ellmender-runner-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut state = Arc::into_inner(test_state(path.clone())).unwrap();
        state.cfg.insecure_dev_mode = true; // launches nothing
        let state = &state;
        let end = now_unix() + 3600;
        let time = ComputeTime { budget_end: end, cap: end + 9999, runner_price: 2.0 };
        save(state, &test_job("plain"), Expect::Absent).await.unwrap();
        runner(state, "plain", 1, false, 600).await.unwrap();
        assert_eq!(load(state, "plain").await.unwrap().unwrap().0.runner.number, 0, "only for jobs with review");

        save(state, &Job { review: true, time, ..test_job("j1") }, Expect::Absent).await.unwrap();
        let job = || async { load(state, "j1").await.unwrap().unwrap().0 };
        let attest = || {
            update(state, "j1", |j| {
                j.runner.endpoint = Some(crate::state::Endpoint { address: "10.0.0.1:1".into(), channel_key: [1; 32], worker_pk: String::new() });
                j.runner_since = Some(now_unix() - 60);
                true
            })
        };
        runner(state, "j1", 2, false, 600).await.unwrap();
        assert_eq!(job().await.runner.number, 0, "not the next number");
        runner(state, "j1", 1, false, 600).await.unwrap();
        attest().await.unwrap();
        runner(state, "j1", 1, false, 600).await.unwrap(); // a repeated request changes nothing
        assert!(job().await.runner.endpoint.is_some());
        runner(state, "j1", 2, false, 600).await.unwrap();
        let j = job().await;
        assert!(j.runner.number == 2 && j.runner.endpoint.is_none() && j.runner.unavailable.is_none(), "a new VM");
        assert!((60..70).contains(&j.runner_seconds), "{}", j.runner_seconds);
        attest().await.unwrap();
        runner(state, "j1", 1, true, 0).await.unwrap(); // late, about the one before
        assert!(job().await.runner.endpoint.is_some());
        for _ in 0..2 {
            runner(state, "j1", 2, true, 0).await.unwrap();
            let j = job().await;
            assert!(j.runner.endpoint.is_none() && j.runner.unavailable.is_some(), "it is never used again");
            assert!((120..135).contains(&j.runner_seconds_until(now_unix() + 999)), "a stopped one costs nothing");
            assert_eq!(j.deadline, end - 2 * j.runner_seconds, "earlier by what they cost");
        }
        runner(state, "j1", 3, false, 1000).await.unwrap();
        let j = job().await;
        assert!(j.runner.number == 3 && j.runner.unavailable.is_some() && j.runner_since.is_none(), "the budget does not last for it");
        runner(state, "j1", 4, false, 800).await.unwrap();
        let j = job().await;
        assert!(j.runner.unavailable.is_none());
        assert_eq!(j.runner_seconds_until(now_unix() + 9999), j.runner_seconds + 800, "it is deleted then");
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn lost_sandboxes_are_replaced_once_and_not_forever() {
        let path = std::env::temp_dir().join(format!("ellmender-sandbox-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut state = Arc::into_inner(test_state(path.clone())).unwrap();
        state.cfg.insecure_dev_mode = true; // launches nothing
        save(&state, &test_job("j1"), Expect::Absent).await.unwrap();
        let state = &state;
        let job = || async { load(state, "j1").await.unwrap().unwrap().0 };
        update(state, "j1", |j| {
            j.sandbox.endpoint = Some(crate::state::Endpoint { address: "10.0.0.1:1".into(), channel_key: [1; 32], worker_pk: String::new() });
            true
        })
        .await
        .unwrap();
        replace_sandbox(state, "j1", 1).await.unwrap();
        replace_sandbox(state, "j1", 1).await.unwrap(); // a repeated request changes nothing
        let j = job().await;
        assert_eq!((j.sandbox.number, j.interruptions), (2, 1));
        assert!(j.sandbox.endpoint.is_none(), "the old key is void");
        assert!(j.use_spot());
        for n in 2..=MAX_SANDBOX_LOSSES {
            replace_sandbox(state, "j1", n).await.unwrap();
        }
        let j = job().await;
        assert!(!j.use_spot() && j.sandbox.unavailable.is_none());
        replace_sandbox(state, "j1", j.sandbox.number).await.unwrap();
        assert!(job().await.sandbox.unavailable.is_some());
        let _ = std::fs::remove_file(&path);
    }
}

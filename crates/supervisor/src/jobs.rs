//! From a beneficiary's @mention (or a grant's starting point) to a running, attested worker.

use std::sync::Arc;

use anyhow::{bail, Context, Result};
use ellmender_core::compute::{self, BootInfo, InstanceHandle, Launch, Role};
use ellmender_core::envelope::ThreadKind;
use ellmender_core::github::{render_thread, Gh, StartingPoint, Thread};
use ellmender_core::policy::ComputeChoice;
use ellmender_core::gcp::GcpToken;
use ellmender_core::llm::Usage;
use ellmender_core::{now_unix, prompt, transcript};
use rand::RngCore;
use serde_json::json;

use crate::audit::{self, Ledger, Takedowns};
use crate::grants::Grant;
use crate::state::{AppState, Finishing, Job, Sandbox};
use crate::store::Expect;
use crate::webhook::Post;

/// Below this remaining budget a grant is not used for a new job.
const MIN_LLM_USD: f64 = 0.5;
const MIN_COMPUTE_SECONDS: i64 = 15 * 60;

fn thread_key(repo: &str, kind: ThreadKind, number: u64) -> String {
    format!("{}#{kind:?}#{number}", repo.to_ascii_lowercase())
}

/// Whether `body` mentions `handle` (e.g. `@ellmender`) as a whole word, case-insensitively.
pub fn mentions(body: &str, handle: &str) -> bool {
    let (body, handle) = (body.to_ascii_lowercase(), handle.to_ascii_lowercase());
    let word = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    body.match_indices(&handle).any(|(i, _)| {
        let before = body[..i].chars().next_back();
        let after = body[i + handle.len()..].chars().next();
        !before.is_some_and(|c| word(c) || c == '@' || c == '.') && !after.is_some_and(word)
    })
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
pub async fn on_post(state: &Arc<AppState>, post: &Post) -> Result<()> {
    if !mentions(&post.body, &state.cfg.mention) {
        return Ok(());
    }
    let gh = state.gh().await?;
    let thread = gh.thread(&post.repo, &post.thread).await?;
    let mut grants = state.grants().for_beneficiary(&post.author).await?;
    grants.retain(|grant| {
        let project = grant.secret.gcp.as_ref().and_then(|g| g.delegated_project.as_ref());
        project.is_none_or(|project| {
            state.cfg.gcp_sponsors.get(project).is_some_and(|login| login.eq_ignore_ascii_case(&post.author))
        })
    });
    if grants.is_empty() {
        let marker = funding_marker(&post.author);
        if !thread.comments.iter().any(|c| c.body.contains(&marker)) {
            let here = post.comment_id.as_deref().map(|c| comment_url(&thread, c)).unwrap_or_else(|| thread.url.clone());
            gh.comment(&thread, &funding_instructions(state, &post.author, &here)).await?;
        }
        return Ok(());
    }
    if let Err(e) = start(state, &gh, thread.clone(), &grants, post.comment_id.clone()).await {
        gh.comment(&thread, &format!("@{} I could not start work on this: {e:#}", post.author)).await?;
    }
    Ok(())
}

/// Start at a grant's starting point, right after the grant was accepted.
pub async fn start_at(state: &Arc<AppState>, sp: &StartingPoint, grant: Arc<Grant>) -> Result<()> {
    let gh = state.gh().await?;
    let thread = gh.thread(&sp.repo, &sp.thread).await?;
    if let Err(e) = start(state, &gh, thread.clone(), std::slice::from_ref(&grant), sp.comment.clone()).await {
        gh.comment(&thread, &format!("@{} I could not start work here: {e:#}", grant.header.beneficiary)).await?;
    }
    Ok(())
}

fn funding_instructions(state: &AppState, login: &str, here: &str) -> String {
    let q = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    format!(
        "{marker}\n@{login} Hi! I am the ellmender, an autonomous AI maintainer. I only act for people whose work \
         is funded.\n\nTo have me work on your mentions, you (or anyone on your behalf) can create a funding grant \
         at {page}?beneficiary={b}&starting_point={sp} . The page encrypts the LLM and cloud credentials in the \
         browser so that only this supervisor can read them. While the grant lasts, every mention of me by you \
         starts work. Every prompt I receive, and the account ids behind the credentials, are published in the \
         [audit log](https://github.com/{audit}).",
        marker = funding_marker(login),
        page = state.cfg.funding_page,
        b = q(login),
        sp = q(here),
        audit = state.cfg.audit_full(),
    )
}

/// The first grant (newest first) that still has enough budget, with its remaining LLM dollars
/// and compute seconds.
async fn pick_grant(state: &AppState, gh: &Gh, grants: &[Arc<Grant>]) -> Result<(Arc<Grant>, f64, i64)> {
    for g in grants {
        let (ledger, _) = Ledger::load(gh, &state.cfg, &g.header.grant_id).await?;
        let usd = g.header.budget.max_llm_usd - ledger.spent_llm_usd;
        let secs = (g.header.budget.max_compute_hours * 3600.0) as i64 - ledger.compute_seconds;
        if usd >= MIN_LLM_USD && secs >= MIN_COMPUTE_SECONDS && state.grants().get(&g.header.grant_id).await?.is_some() {
            return Ok((g.clone(), usd, secs));
        }
    }
    bail!("the budget of your funding grant is used up; a new grant is needed")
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

/// A fresh access token for the job's GCP credentials (cached per process for 40 minutes).
pub async fn gcp_token(state: &AppState, job: &Job) -> Result<Option<GcpToken>> {
    let Some(g) = &job.secret.gcp else { return Ok(None) };
    let mut cache = state.gcp_tokens.lock().await;
    if let Some((t, at)) = cache.get(&job.id) {
        if now_unix() - at < 40 * 60 {
            return Ok(Some(t.clone()));
        }
    }
    let t = crate::grants::compute_token(state, g).await?;
    cache.insert(job.id.clone(), (t.clone(), now_unix()));
    Ok(Some(t))
}

// --- Starting --------------------------------------------------------------------------------

async fn start(state: &Arc<AppState>, gh: &Gh, thread: Thread, grants: &[Arc<Grant>], focus: Option<String>) -> Result<()> {
    let (takedowns, _) = Takedowns::load(gh, &state.cfg).await?;
    if takedowns.contains(&thread.repo) {
        bail!("this repository is under a legal hold");
    }
    let (grant, usd, secs) = pick_grant(state, gh, grants).await?;
    let tkey = thread_key(&thread.repo, thread.thread.kind, thread.thread.number);
    // One job per thread: a lock item that expires by itself should a finish never happen.
    let lock_until = now_unix() + (state.cfg.max_job_minutes as i64 * 60).min(secs) + 3600;
    if !state.store.put(THREAD_PK, &tkey, "busy", Expect::Absent, Some(lock_until)).await? {
        bail!("I am already working on this thread; mention me again when the current job has finished");
    }
    let result = start_inner(state, gh, thread, grant, usd, secs, focus, tkey.clone()).await;
    if result.is_err() {
        let _ = state.store.delete(THREAD_PK, &tkey).await;
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn start_inner(
    state: &Arc<AppState>,
    gh: &Gh,
    mut thread: Thread,
    grant: Arc<Grant>,
    remaining_usd: f64,
    remaining_secs: i64,
    focus: Option<String>,
    tkey: String,
) -> Result<()> {
    let cfg = &state.cfg;
    let header = grant.header.clone();
    let mut secret = grant.secret.clone();
    // The grant's model, if the operator still runs it; the job keeps it from now on.
    let model = cfg.llm.resolve(secret.model.as_deref())?;
    secret.model = Some(model.id.to_string());

    // The exact prompt, published before acting. The funding identity was determined and
    // published when the grant was accepted.
    let started_at = now_unix();
    let mut rnd = [0u8; 6];
    rand::thread_rng().fill_bytes(&mut rnd);
    let job_id = format!("{}-{}", started_at, hex::encode(rnd));
    let focus_url = focus.as_deref().map(|c| comment_url(&thread, c));
    let user_prompt = render_thread(&thread, &header.beneficiary, focus_url.as_deref());
    let audit_dir = audit::job_dir(started_at, &header.beneficiary, &thread.repo, &thread.thread, focus.as_deref());
    let deadline = started_at + (cfg.max_job_minutes as i64 * 60).min(remaining_secs);
    let record = json!({
        "job_id": job_id,
        "thread": thread.url,
        "request": focus_url,
        "repo": thread.repo,
        "beneficiary": header.beneficiary,
        "grant_id": header.grant_id,
        "grant_record": grant.audit_url,
        "budget": {"max_llm_usd_for_job": remaining_usd, "deadline": deadline},
        "funding_identity": grant.identity,
        "model": model.id,
        "provider_model_id": model.id_for(secret.llm),
        "llm_provider": secret.llm,
        "compute_provider": secret.compute,
        "spot": header.spot,
        "constitution_sha256": prompt::constitution_sha256(),
        "supervisor_version": env!("CARGO_PKG_VERSION"),
        "worker_release": cfg.worker,
        "attestation": if cfg.insecure_dev_mode { "UNATTESTED (insecure_dev_mode)" } else { "required" },
    });
    let transcript_url = transcript::url(&cfg.transcripts_full(), &audit_dir);
    let viewer_url = cfg.viewer_job_url(&audit_dir);
    let viewer_note = viewer_url.as_ref().map(|u| format!(" It is easier to read in the\n[viewer]({u}).")).unwrap_or_default();
    let record_md = format!(
        "# ellmender job `{job_id}`\n\nThis record was published **before** the job acted. The transcript of the work is\n\
         published in [`{}`]({transcript_url}).{viewer_note}\n\n\
         ```json\n{}\n```\n\n## User prompt (verbatim)\n\n`````text\n{user_prompt}\n`````\n\n\
         The system prompt is the constitution with SHA-256 `{}` plus the job facts above.\n",
        cfg.transcripts_repo,
        serde_json::to_string_pretty(&record)?,
        prompt::constitution_sha256(),
    );
    let audit_url = audit::write_record(gh, cfg, &audit_dir, &record_md, &format!("job {job_id}: record")).await?;
    Ledger::update(gh, cfg, &header.grant_id, |l| {
        l.beneficiary = header.beneficiary.clone();
        l.jobs.push(job_id.clone());
    })
    .await?;

    let follow = viewer_url.map(|u| format!(" [Follow the work here]({u}).")).unwrap_or_default();
    gh.comment(
        &thread,
        &format!(
            "Working on this for @{} (funded by [grant `{}`]({}), compute in {} account `{}`). \
             The prompt is in the [audit record]({audit_url}).{follow}",
            header.beneficiary,
            &header.grant_id[..12.min(header.grant_id.len())],
            grant.audit_url,
            match secret.compute { ComputeChoice::Aws => "AWS", ComputeChoice::Gcp => "GCP" },
            grant.identity.compute.account_id,
        ),
    )
    .await?;

    // The posts live on in the prompt; the record keeps only what is needed to comment.
    thread.body.clear();
    thread.comments.clear();
    let job = Job {
        id: job_id.clone(),
        header,
        secret,
        thread,
        thread_key: tkey,
        prompt: user_prompt,
        audit_dir,
        audit_url,
        started_at,
        deadline,
        max_llm_usd: remaining_usd,
        instance: None,
        sandbox: Sandbox { number: 1, ..Default::default() },
        session: None,
        attested: None,
        github_repos: Vec::new(),
        usage: Default::default(),
        usage_base: Default::default(),
        attempts: 1,
        interruptions: 0,
        org_actions_done: 0,
        finishing: None,
    };
    // Record first, so that the tick can clean up whatever happens next.
    anyhow::ensure!(save(state, &job, Expect::Absent).await?, "job id collision");
    if let Err(e) = launch_both(state, &job).await {
        finish(state, &job_id, &format!("The worker could not be launched: {e:#}"), false).await?;
        return Err(e);
    }
    Ok(())
}

/// Most proxy VMs that may be started for a job (first attempt plus resumes).
const MAX_ATTEMPTS: u32 = 4;
/// Most sandbox VMs that may be lost before a job gets no other.
const MAX_SANDBOX_LOSSES: u32 = 6;
/// A job is not resumed with less time than this left.
const MIN_RESUME_SECS: i64 = 15 * 60;
/// A job whose worker VM has not been recorded after this long failed to launch.
const LAUNCH_GRACE_SECS: i64 = 10 * 60;

/// Start the job's current proxy or sandbox VM. `None` in insecure dev mode.
async fn launch(state: &AppState, job: &Job, role: Role) -> Result<Option<InstanceHandle>> {
    let cfg = &state.cfg;
    let (number, spot) = match role {
        Role::Proxy => (job.attempts, false),
        Role::Sandbox => (job.sandbox.number, job.use_spot()),
    };
    if cfg.insecure_dev_mode {
        tracing::warn!(job = %job.id, role = role.name(), number, "insecure_dev_mode: not launching a VM; start the worker manually");
        return Ok(None);
    }
    let launch = Launch {
        boot: BootInfo { job_id: job.id.clone(), supervisor_url: cfg.public_url.clone(), role },
        number,
        spot,
        max_runtime_secs: (job.deadline - now_unix()).max(60) as u64,
    };
    let handle = match job.secret.compute {
        ComputeChoice::Gcp => {
            let g = job.secret.gcp.as_ref().context("GCP credentials missing")?;
            let token = gcp_token(state, job).await?.context("GCP token")?;
            compute::launch_gcp(&state.http, &token, &g.zone, &cfg.worker, &launch).await?
        }
        ComputeChoice::Aws => {
            compute::launch_aws(&state.http, job.secret.aws.as_ref().context("AWS credentials missing")?, &cfg.worker, &launch).await?
        }
    };
    tracing::info!(job = %job.id, role = role.name(), number, spot, "VM launched");
    Ok(Some(handle))
}

/// Start both VMs of a job (as recorded in `job`) and record them, also if only one started, so
/// that finishing the job terminates it.
async fn launch_both(state: &AppState, job: &Job) -> Result<()> {
    let (proxy, sandbox) = tokio::join!(launch(state, job, Role::Proxy), launch(state, job, Role::Sandbox));
    update(state, &job.id, |j| {
        j.instance = proxy.as_ref().ok().cloned().flatten();
        j.sandbox.instance = sandbox.as_ref().ok().cloned().flatten();
        true
    })
    .await?;
    proxy.context("proxy VM")?;
    sandbox.context("sandbox VM")?;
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

async fn terminate(state: &AppState, job: &Job, handle: &InstanceHandle) {
    let token = match gcp_token(state, job).await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(job = %job.id, "GCP token for termination: {e:#}");
            None
        }
    };
    if let Err(e) = compute::terminate(&state.http, handle, token.as_ref(), job.secret.aws.as_ref()).await {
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
                None if !state.cfg.insecure_dev_mode && now - job.started_at > LAUNCH_GRACE_SECS => {
                    finish(state, &job.id, "The worker VM was never recorded as launched.", false).await
                }
                None => Ok(()),
                Some(handle) => {
                    let token = gcp_token(state, &job).await.unwrap_or(None);
                    match compute::is_alive(&state.http, handle, token.as_ref(), job.secret.aws.as_ref()).await {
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
        old_handles = j.instance.take().into_iter().chain(j.sandbox.instance.take()).collect();
        j.sandbox = Sandbox { number: j.sandbox.number + 1, ..Default::default() };
        j.session = None;
        j.attested = None;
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

/// A condensed, text-only account of earlier attempts for a resumed worker. Thinking blocks are
/// left out (they cannot be replayed into a new conversation anyway).
pub fn resume_context(tail: &[serde_json::Value], max_chars: usize) -> String {
    fn clip(s: &str, n: usize) -> String {
        if s.chars().count() <= n { s.to_string() } else { format!("{}…", s.chars().take(n).collect::<String>()) }
    }
    let mut lines: Vec<String> = Vec::new();
    for m in tail {
        let role = m["role"].as_str().unwrap_or("?");
        let blocks = match &m["content"] {
            serde_json::Value::Array(a) => a.clone(),
            serde_json::Value::String(s) => vec![json!({"type": "text", "text": s})],
            _ => vec![],
        };
        for b in blocks {
            let line = match b["type"].as_str() {
                Some("text") => format!("[{role}] {}", clip(b["text"].as_str().unwrap_or_default(), 1500)),
                Some("tool_use") => format!("[{role} → {}] {}", b["name"].as_str().unwrap_or("?"), clip(&b["input"].to_string(), 600)),
                Some("tool_result") => {
                    let c = match &b["content"] { serde_json::Value::String(s) => s.clone(), other => other.to_string() };
                    format!("[result] {}", clip(&c, 400))
                }
                _ => continue,
            };
            lines.push(line);
        }
    }
    // Keep the most recent part that fits.
    let mut out: Vec<String> = Vec::new();
    let mut used = 0;
    for l in lines.into_iter().rev() {
        if used + l.len() > max_chars {
            out.push("[… earlier steps omitted …]".into());
            break;
        }
        used += l.len() + 1;
        out.push(l);
    }
    out.reverse();
    out.join("\n")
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
    for handle in job.instance.iter().chain(&job.sandbox.instance) {
        terminate(state, &job, handle).await;
    }
    let compute_secs = fin.at - job.started_at;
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
        let result = format!(
            "# Result of job `{job_id}`\n\n- finished by: {}\n- estimated LLM cost: ${usd:.2}\n- tokens: {} in / {} out / {} cache-read\n\
             - compute: {} min\n- proxy VMs: {}, sandbox VMs lost: {}\n- attested proxy: `{}`\n- attested sandbox: `{}`\n\n## Summary\n\n{}\n",
            if fin.by_worker { "worker" } else { "supervisor" },
            total.input_tokens,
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
    fn mention_detection() {
        use super::mentions;
        assert!(mentions("@ellmender please fork", "@ellmender"));
        assert!(mentions("hey @Ellmender, thanks", "@ellmender"));
        assert!(mentions("(@ellmender)", "@ellmender"));
        assert!(!mentions("@ellmender-bot", "@ellmender"));
        assert!(!mentions("@ellmenders", "@ellmender"));
        assert!(!mentions("mail me@ellmender.org", "@ellmender"));
        assert!(!mentions("nothing here", "@ellmender"));
    }

    #[test]
    fn resume_context_keeps_recent_steps() {
        let tail: Vec<serde_json::Value> = (0..50)
            .map(|i| serde_json::json!({"role": "assistant", "content": [
                {"type": "thinking", "thinking": "secret"},
                {"type": "text", "text": format!("step {i}")},
                {"type": "tool_use", "id": "t", "name": "bash", "input": {"command": "ls"}}
            ]}))
            .collect();
        let ctx = super::resume_context(&tail, 300);
        assert!(ctx.contains("step 49"));
        assert!(!ctx.contains("step 0\n"));
        assert!(!ctx.contains("secret"));
        assert!(ctx.starts_with("[… earlier steps omitted …]"));
    }
}

#[cfg(test)]
pub(crate) mod store_tests {
    use super::*;
    use crate::state::Job;
    use ellmender_core::envelope::{Budget, Header, SupervisorKey, ThreadRef};
    use ellmender_core::policy::{ComputeChoice, LlmChoice, SecretPayload};

    pub(crate) fn test_state(path: std::path::PathBuf) -> Arc<AppState> {
        use rsa::pkcs1::EncodeRsaPrivateKey;
        let pem = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 1024).unwrap().to_pkcs1_pem(Default::default()).unwrap();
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
            http,
            store: crate::store::Store::File(crate::store::FileStore::open(path).unwrap()),
            dispatcher: crate::tasks::Dispatcher::Local,
            aws: None,
            gcp_tokens: Default::default(),
        })
    }

    pub(crate) fn test_job(id: &str) -> Job {
        Job {
            id: id.into(),
            header: Header {
                v: 1,
                kid: String::new(),
                epk: String::new(),
                beneficiary: "alice".into(),
                starting_point: None,
                grant_id: "g".repeat(32),
                created_at: 0,
                expires_at: now_unix() + 3600,
                budget: Budget { max_llm_usd: 5.0, max_compute_hours: 1.0 },
                spot: true,
            },
            secret: SecretPayload {
                llm: LlmChoice::Anthropic,
                model: None,
                compute: ComputeChoice::Aws,
                aws: None,
                gcp: None,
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
            deadline: now_unix() + 3600,
            max_llm_usd: 5.0,
            instance: None,
            sandbox: Sandbox { number: 1, ..Default::default() },
            session: None,
            attested: None,
            github_repos: vec![],
            usage: Default::default(),
            usage_base: Default::default(),
            attempts: 1,
            interruptions: 0,
            org_actions_done: 0,
            finishing: None,
        }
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
    async fn lost_sandboxes_are_replaced_once_and_not_forever() {
        let path = std::env::temp_dir().join(format!("ellmender-sandbox-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut state = Arc::into_inner(test_state(path.clone())).unwrap();
        state.cfg.insecure_dev_mode = true; // launches nothing
        save(&state, &test_job("j1"), Expect::Absent).await.unwrap();
        let state = &state;
        let job = || async { load(state, "j1").await.unwrap().unwrap().0 };
        update(state, "j1", |j| {
            j.sandbox.endpoint = Some(crate::state::Endpoint { address: "10.0.0.1:1".into(), channel_key: [1; 32] });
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
